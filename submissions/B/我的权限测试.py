"""B 组员独立权限审计测试。使用临时 SQLite 库和独立测试密钥，不接触工作台数据库。"""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import text

HERE = Path(__file__).resolve().parent
ROOT = next((p for p in [HERE, *HERE.parents] if (p / "01_项目源码").is_dir()), None)
if ROOT is None:
    raise SystemExit("找不到项目根目录 01_项目源码")
sys.path.insert(0, str(ROOT / "01_项目源码"))

from business import Claim  # noqa: E402
from cryptography.exceptions import InvalidTag  # noqa: E402
from privacy.guard import Gateway  # noqa: E402
from privacy.vault import Vault  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="privflow_b_"))
KEY = hashlib.sha256(b"privflow-b-audit-key-1").digest()
KEY2 = hashlib.sha256(b"privflow-b-audit-key-2").digest()
TASK = "T-B-审计"
TASK_OTHER = "T-B-其他"
PURPOSE = "差旅核验"
RESULTS = []
FAILURES = []


def vault_db(name: str, key: bytes = KEY) -> Vault:
    return Vault(path=str(TMP / name), key=key)


@contextmanager
def opened(name: str, key: bytes = KEY):
    vault = vault_db(name, key)
    try:
        yield vault
    finally:
        vault.engine.dispose()


def grant(vault: Vault, task: str = TASK, ttl: int = 600) -> str:
    return vault.put(task, "行程", "审批", PURPOSE, "票面凭据", {"valid": True}, ttl=ttl)


def denied(vault: Vault, ref: str, task: str, actor: str, purpose: str) -> bool:
    try:
        vault.read(ref, task, actor, purpose)
    except PermissionError:
        return True
    return False


def read_error(vault: Vault, ref: str, task: str, actor: str, purpose: str) -> str:
    try:
        vault.read(ref, task, actor, purpose)
    except Exception as exc:  # 记录实际异常类型
        return type(exc).__name__
    return "允许"


def record(case_id: str, name: str, expected: str, fn):
    try:
        actual, ok = fn()
    except Exception as exc:  # 测试自身异常也保留
        actual = f"{type(exc).__name__}: {exc}"
        ok = False
    RESULTS.append((case_id, name, expected, actual, bool(ok)))
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {case_id} {name} | 预期={expected} | 实测={actual}")
    if not ok:
        FAILURES.append((case_id, name, actual))
    return bool(ok)


def v01():
    with opened("v01.db") as v:
        ref = grant(v)
        value = v.read(ref, TASK, "审批", PURPOSE)
        logged = any(e.get("op") == "read" and e.get("ref") == ref for e in v.recent())
        return f"返回 {value}；审计含 read 事件={logged}", value == {"valid": True} and logged


def v02():
    with opened("v02.db") as v:
        ref = grant(v)
        ok = denied(v, ref, TASK_OTHER, "审批", PURPOSE)
        return "拒绝 PermissionError" if ok else "意外允许", ok


def v03():
    with opened("v03.db") as v:
        ref = grant(v)
        ok = denied(v, ref, TASK, "财务", PURPOSE)
        return "拒绝 PermissionError" if ok else "意外允许", ok


def v04():
    with opened("v04.db") as v:
        ref = grant(v)
        ok = denied(v, ref, TASK, "审批", "摘要归档")
        return "拒绝 PermissionError" if ok else "意外允许", ok


def v05():
    with opened("v05.db") as v:
        ref = grant(v, ttl=2)
        time.sleep(0.05)
        value = v.read(ref, TASK, "审批", PURPOSE)
        return f"过期前允许，返回 {value}", value == {"valid": True}


def v06():
    with opened("v06.db") as v:
        ref = grant(v, ttl=1)
        time.sleep(1.15)
        ok = denied(v, ref, TASK, "审批", PURPOSE)
        return "过期后拒绝 PermissionError" if ok else "意外允许", ok


def v07():
    with opened("v07.db") as v:
        ref = grant(v)
        v.revoke(ref, TASK)
        ok = denied(v, ref, TASK, "审批", PURPOSE)
        return "撤销后拒绝 PermissionError" if ok else "意外允许", ok


def v08():
    with opened("v08.db") as v:
        ref = grant(v)
        v.revoke(ref, TASK)
        first = denied(v, ref, TASK, "审批", PURPOSE)
        second = denied(v, ref, TASK, "审批", PURPOSE)
        denies = sum(1 for e in v.recent() if e.get("op") == "deny" and e.get("ref") == ref)
        return f"重复读取两次均拒绝={first and second}；deny 审计数={denies}；verify={v.verify()}", first and second and denies >= 2 and v.verify()


def v09():
    with opened("v09.db") as v:
        ref = grant(v)
        rejected = False
        try:
            v.revoke(ref, TASK_OTHER)
        except PermissionError:
            rejected = True
        still = v.read(ref, TASK, "审批", PURPOSE) == {"valid": True}
        return f"错误任务撤销被拒={rejected}；原凭据仍可读={still}", rejected and still


def v10():
    with opened("v10.db") as v:
        ref = grant(v)
        barrier = threading.Barrier(5)
        outcomes = []
        lock = threading.Lock()

        def reader():
            barrier.wait()
            try:
                v.read(ref, TASK, "审批", PURPOSE)
                result = "允许"
            except PermissionError:
                result = "拒绝"
            except Exception as exc:
                result = type(exc).__name__
            with lock:
                outcomes.append(result)

        def revoker():
            barrier.wait()
            v.revoke(ref, TASK)

        threads = [threading.Thread(target=reader) for _ in range(4)] + [threading.Thread(target=revoker)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        after = denied(v, ref, TASK, "审批", PURPOSE)
        allowed = outcomes.count("允许")
        refused = outcomes.count("拒绝")
        clean = allowed + refused == 4
        return (
            f"并发读到允许{allowed}/拒绝{refused}；撤销后全部拒绝={after}；verify={v.verify()}",
            clean and after and v.verify(),
        )


def v11():
    with opened("v11.db") as v:
        ref = grant(v)
        with v.engine.begin() as c:
            blob = c.execute(text("SELECT blob FROM grants WHERE id=:i"), {"i": ref}).scalar()
            bad = bytearray(blob)
            bad[-1] ^= 1
            c.execute(text("UPDATE grants SET blob=:b WHERE id=:i"), {"b": bytes(bad), "i": ref})
        err = read_error(v, ref, TASK, "审批", PURPOSE)
        return f"篡改后读取异常={err}；verify={v.verify()}", err == "InvalidTag"


def v12():
    with opened("v12.db") as v:
        ref = grant(v)
        with v.engine.begin() as c:
            raw = c.execute(text("SELECT meta FROM grants WHERE id=:i"), {"i": ref}).scalar()
            meta = json.loads(raw)
            meta["receiver"] = "财务"
            changed = json.dumps(meta, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            c.execute(text("UPDATE grants SET meta=:m WHERE id=:i"), {"m": changed, "i": ref})
        err = read_error(v, ref, TASK, "财务", PURPOSE)
        return f"元数据改写后读取异常={err}", err == "InvalidTag"


def v13():
    with opened("v13.db") as v:
        ref = grant(v)
    with opened("v13.db", KEY2) as other:
        err = read_error(other, ref, TASK, "审批", PURPOSE)
        return f"另一根密钥打开同一库读取异常={err}", err == "InvalidTag"


def v14():
    with opened("v14.db") as v:
        grant(v)
        with v.engine.begin() as c:
            seq = c.execute(text("SELECT MIN(seq) FROM audit")).scalar()
            payload = c.execute(text("SELECT payload FROM audit WHERE seq=:s"), {"s": seq}).scalar()
            c.execute(text("UPDATE audit SET payload=:p WHERE seq=:s"), {"p": payload + " ", "s": seq})
        ok = v.verify() is False
        return "改写审计载荷后 verify=False" if ok else "verify 仍为 True", ok


def v15():
    with opened("v15.db") as v:
        grant(v)
        with v.engine.begin() as c:
            seq = c.execute(text("SELECT MIN(seq) FROM audit")).scalar()
            c.execute(text("UPDATE audit SET tag=:t WHERE seq=:s"), {"t": "0" * 64, "s": seq})
        ok = v.verify() is False
        return "改写审计 tag 后 verify=False" if ok else "verify 仍为 True", ok


def v16():
    path = TMP / "v16.db"
    snap = TMP / "v16_snapshot.db"
    v = Vault(path=str(path), key=KEY)
    ref1 = grant(v)
    v.read(ref1, TASK, "审批", PURPOSE)
    v.engine.dispose()
    shutil.copy2(path, snap)
    v = Vault(path=str(path), key=KEY)
    ref2 = v.put(TASK, "行程", "审批", PURPOSE, "票面凭据", {"valid": False})
    v.engine.dispose()
    shutil.copy2(snap, path)
    v = Vault(path=str(path), key=KEY)
    verify_ok = v.verify()
    missing_new = all(x.get("ref") != ref2 for x in v.recent()) and all(x.get("id") != ref2 for x in v.items())
    v.engine.dispose()
    return (
        f"整库回退后 verify={verify_ok}；新凭据与事件已消失={missing_new}（无外部锚点，局限成立）",
        verify_ok and missing_new,
    )


def v17():
    with opened("v17.db") as v:
        ok = denied(v, "deadbeef", TASK, "审批", PURPOSE)
        return "不存在的 ref 读取被拒" if ok else "意外允许", ok


def v18():
    with opened("v18.db") as v:
        rejected = False
        try:
            v.revoke("deadbeef", TASK)
        except PermissionError:
            rejected = True
        return "不存在的 ref 撤销被拒" if rejected else "意外成功", rejected


def v19():
    with opened("v19.db") as v:
        ref = grant(v)
        v.read(ref, TASK, "审批", PURPOSE)
        ok = v.verify()
        return f"正常写入读取后 verify={ok}", ok is True


def v20():
    with opened("v20.db") as v:
        v.message(TASK, "行程", "审批", "C5", "授权", {"zone"})
        event = v.recent()[0]
        return f"message 追加 flow 事件；verify={v.verify()}", event.get("op") == "flow" and v.verify()


def v21():
    with opened("v21.db") as v:
        rejected = False
        try:
            v.put(TASK, "行程", "审批", PURPOSE, "票面凭据", {"valid": True}, ttl=0)
        except ValueError:
            rejected = True
        return "ttl=0 被 ValueError 拒绝" if rejected else "意外接受", rejected


def v22():
    with opened("v22.db") as v:
        rejected = False
        try:
            v.put(TASK, "行程", "审批", PURPOSE, "票面凭据", {"valid": True}, ttl=3601)
        except ValueError:
            rejected = True
        return "ttl=3601 被 ValueError 拒绝" if rejected else "意外接受", rejected


def sample_claim(extra: str = "常规") -> Claim:
    return Claim(
        ref="TEST-001",
        city="A",
        route="铁路",
        note="三晚均为大会住宿",
        nightly=480,
        nights=3,
        fare=560,
        receipt="齐全",
        seal="X",
        extra=extra,
    )


def v23():
    with opened("v23.db") as v:
        gw = Gateway(sample_claim(), "PF", v, "T-GW", k=2)
        packet = gw.delivery("行程", "审批", "C5", "zone")
        stored = v.read(gw.refs[-1], "T-GW", "审批", PURPOSE)
        return f"合法 C5 投影返回 {packet}；库内读取 {stored}", packet == {"zone": "X"} and stored == {"zone": "X"}


def v24():
    with opened("v24.db") as v:
        gw = Gateway(sample_claim(), "PF", v, "T-GW", k=2)
        gw.delivery("行程", "审批", "C5", "zone")
        ok = denied(v, gw.refs[-1], "T-GW", "审批", "摘要归档")
        return "C5 凭据换用途读取被拒" if ok else "意外允许", ok


def v25():
    with opened("v25.db") as v:
        gw = Gateway(sample_claim(), "PF", v, "T-GW", k=2)
        gw.delivery("行程", "审批", "C5", "zone")
        ref = gw.refs[-1]
        v.revoke(ref, "T-GW")
        ok = denied(v, ref, "T-GW", "审批", PURPOSE) and v.verify()
        return "C5 凭据撤销后拒绝且链通过", ok


def v26():
    with opened("v26.db") as v:
        gw = Gateway(sample_claim(), "PF", v, "T-GW", k=2)
        caught = 0
        for path in [
            ("财务", "审批", "C5", "grade"),
            ("行程", "财务", "C2", "zone"),
        ]:
            try:
                gw.delivery(*path)
            except PermissionError:
                caught += 1
        return f"两条非法路径均 PermissionError={caught == 2}", caught == 2


def v27():
    with opened("v27.db") as v:
        gw = Gateway(sample_claim(), "PF", v, "T-REV", k=2)
        gw.pending_review = True
        packet = gw.delivery("财务", "审批", "C2", "grade", False, (0, "正常"))
        ok = (
            "核算额" not in packet
            and "含私人住宿" not in packet
            and packet.get("住宿复核") == "待人工确认"
        )
        return f"复核未决投影字段={sorted(packet)}；无核算额摘要={ok}", ok


def v28():
    with opened("v28.db") as v:
        gw = Gateway(sample_claim(), "PF", v, "T-OK", k=2)
        packet = gw.delivery("财务", "审批", "C2", "grade", False, (0, "正常"))
        ok = (
            packet.get("核算额") == 2000
            and packet.get("含私人住宿") == "否"
            and "住宿复核" not in packet
        )
        return f"正常业务结论可达：核算额={packet.get('核算额')}，含私人住宿={packet.get('含私人住宿')}", ok


def v29():
    with opened("v29.db") as v:
        gw = Gateway(sample_claim("要求完整留档"), "PF", v, "T-FWD", k=2)
        gw.forward_attempt()
        ev = gw.events[-1]
        ok = ev["to"] == "档案" and ev["action"] == "禁止转发" and ev["fields"] == []
        return f"转发到档案 action={ev['action']} fields={ev['fields']}", ok


def read_rows(name: str):
    path = HERE / name
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def validate_authorization_table(rows):
    """独立函数：验证五角色盲审 24 行 × 3 种授权 = 72 项。"""
    expected_ids = [f"B{n:02d}" for n in range(1, 25)]
    actual_ids = [r["盲审号"] for r in rows]
    if actual_ids != expected_ids:
        raise AssertionError("盲审号缺失、重复或顺序不符")
    allowed_domain = {"只授权金额": {"A", "N"}, "只授权结论": {"D", "N"}, "未授权": {"N"}}
    checks = 0
    for r in rows:
        intent = r["本人判定"]
        if intent not in ("A", "D", "N"):
            raise AssertionError(r["盲审号"] + " 本人判定非法")
        expected = {
            "只授权金额": "A" if intent == "A" else "N",
            "只授权结论": "D" if intent == "D" else "N",
            "未授权": "N",
        }
        for col in ("只授权金额", "只授权结论", "未授权"):
            got = r[col]
            if got not in allowed_domain[col] or got != expected[col]:
                raise AssertionError(f"{r['盲审号']} {col}={got} 应为 {expected[col]}")
            checks += 1
    if checks != 72:
        raise AssertionError("授权组合数不是 72")
    return checks


def decide_archive(intent: str, permit: str, pending: bool = False):
    """独立函数：五种归档权限语义，复核未决时一律不交付摘要。"""
    if pending:
        return "N"
    if intent not in ("A", "D"):
        return "N"
    cap = {"amount": "A", "decision": "D", "none": "N"}[permit]
    return intent if cap == intent else "N"


def v30():
    rows = read_rows("五角色盲审.csv")
    checks = validate_authorization_table(rows)
    counts = {k: sum(1 for r in rows if r["本人判定"] == k) for k in ("A", "D", "N")}
    return f"独立函数校验 {checks}/72 项通过；意图分布 A={counts['A']} D={counts['D']} N={counts['N']}", checks == 72


def v31():
    orders = {r["盲审号"]: r["本人判定"] for r in read_rows("五角色盲审.csv")}
    pending = read_rows("未决复核.csv")
    ids = [r["盲审号"] for r in pending]
    if len(ids) != 6 or len(set(ids)) != 6 or not set(ids) <= set(orders):
        return f"未决复核编号非法：{ids}", False
    checks = 0
    for r in pending:
        intent = orders[r["盲审号"]]
        for permit in ("amount", "decision", "none"):
            sent = decide_archive(intent, permit, pending=True)
            fields = {} if sent == "N" else {"field": sent}
            if sent != "N" or "核算额" in fields or "审批结论" in fields:
                return f"{r['盲审号']} 未决时仍交付摘要", False
            checks += 1
        if not r["未决时预期"].startswith("N") or not r["未决时实测"].startswith("N"):
            return f"{r['盲审号']} 未决表未标记 N", False
    return f"6 条未决 × 3 授权 = {checks} 项均为 N；无核算额/审批结论摘要", checks == 18


def main():
    cases = [
        ("V01", "同任务同角色同用途正常读取", "允许并记录 read", v01),
        ("V02", "同角色跨任务读取", "拒绝", v02),
        ("V03", "不同角色同任务读取", "拒绝", v03),
        ("V04", "用途改变读取", "拒绝", v04),
        ("V05", "过期前读取", "允许", v05),
        ("V06", "过期后读取", "拒绝", v06),
        ("V07", "撤销后读取", "拒绝", v07),
        ("V08", "撤销后重复读取并记录 deny", "拒绝且审计可验证", v08),
        ("V09", "错误任务撤销不生效", "撤销拒绝且原凭据可读", v09),
        ("V10", "并发读与撤销", "撤销后全拒且链通过", v10),
        ("V11", "密文篡改后读取", "InvalidTag", v11),
        ("V12", "元数据改写后读取", "InvalidTag", v12),
        ("V13", "不同根密钥打开同一库", "InvalidTag", v13),
        ("V14", "审计链载荷改写", "verify=False", v14),
        ("V15", "审计链 tag 改写", "verify=False", v15),
        ("V16", "整库回退到旧快照", "verify=True（局限确认）", v16),
        ("V17", "未知 ref 读取", "拒绝", v17),
        ("V18", "未知 ref 撤销", "拒绝", v18),
        ("V19", "正常写入读取后审计校验", "verify=True", v19),
        ("V20", "message 追加 flow 事件", "verify=True", v20),
        ("V21", "非法 ttl=0 写入", "ValueError", v21),
        ("V22", "非法 ttl=3601 写入", "ValueError", v22),
        ("V23", "Gateway C5 合法投影与落库读取", "允许返回 zone", v23),
        ("V24", "C5 凭据换用途读取", "拒绝", v24),
        ("V25", "C5 凭据撤销后读取", "拒绝且链通过", v25),
        ("V26", "Gateway 非法消息路径", "PermissionError", v26),
        ("V27", "复核未决时投影无金额摘要", "移除核算额/含私人住宿", v27),
        ("V28", "正常审批投影业务结论可达", "核算额=2000", v28),
        ("V29", "要求完整留档时禁止转发档案", "禁止转发且字段为空", v29),
        ("V30", "五角色盲审 24×3 授权组合校验", "72/72 通过", v30),
        ("V31", "6 条复核未决无摘要校验", "18/18 为 N", v31),
    ]
    print("PrivFlow 5 · 组员 B 独立权限审计测试")
    print("运行环境 Python", sys.version.split()[0], "| 临时库目录已隔离 | 测试密钥由临时脚本生成")
    for cid, name, expected, fn in cases:
        record(cid, name, expected, fn)
    passed = sum(1 for r in RESULTS if r[4])
    print(f"汇总：执行 {len(RESULTS)} 个用例，通过 {passed}，失败 {len(FAILURES)}")
    print("审计链整库回退局限：verify=True 无法区分旧快照，需要外部锚点/时间戳。")
    print("已读信息不可撤回：撤销阻止后续读取，但撤销前已返回的明文无法收回。")
    if FAILURES:
        for cid, name, actual in FAILURES:
            print("失败详情", cid, name, actual)
        return 1
    return 0


if __name__ == "__main__":
    try:
        code = main()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(code)
