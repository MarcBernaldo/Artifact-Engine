"""UAC 3.4.0 renamed its `ps` listings and put the user first; 3.5.0 listed the
routes of every table and gave ip6tables files of its own (issue 10). Both forms
are read, and give the same rows. Synthetic outputs: documentation addresses only."""
from __future__ import annotations

import csv
import logging
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from artifact_engine.handlers import _uacps, lin_firewall, lin_proc_identity, lin_process_network

OLD = {"ps_-axo_pid_user_lstart_args.txt": """\
    PID USER     STARTED                  COMMAND
      1 root     Tue May 26 16:07:00 2026 /sbin/init
     42 1001     Fri Jun  5 06:08:00 2026 rclone  sync /srv s3:bucket
""", "ps_-axo_pid_user_cgroup.txt": """\
    PID USER     CGROUP
      1 root     0::/init.scope
     42 1001     0::/kubepods.slice/cri-containerd-ab12.scope
"""}
NEW = {"ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt": """\
USER         PID    PPID %CPU %MEM TT       STAT                  STARTED COMMAND
root           1       0  0.0  0.1 ?        Ss   Tue May 26 16:07:00 2026 /sbin/init
1001          42       1 12.5  0.3 pts/0    Sl+  Fri Jun  5 06:08:00 2026 rclone  sync /srv s3:bucket
""", "ps_-eo_user_pid_ppid_cgroup.txt": """\
USER         PID    PPID CGROUP
root           1       0 0::/init.scope
1001          42       1 0::/kubepods.slice/cri-containerd-ab12.scope
"""}


def _lr(tmp_path: Path, files: dict[str, str], folder: str = "process") -> Path:
    d = tmp_path / "live_response" / folder
    d.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (d / name).write_text(text, encoding="utf-8")
    return tmp_path / "live_response"


def _read(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _ctx(tmp_path: Path, **kw):
    return SimpleNamespace(evidence=tmp_path, out=tmp_path / "out", assets=tmp_path / "assets", **kw)


@pytest.mark.parametrize("files,ppids", [(OLD, ["", ""]), (NEW, ["0", "1"])])
def test_both_forms_of_ps_read_the_same(tmp_path, files, ppids):
    lr = _lr(tmp_path, files)
    got = _uacps.processes(lr)
    # a user that is a number is still the user, not the PID
    assert [(p.pid, p.user, p.started, p.command) for p in got] == [
        ("1", "root", "Tue May 26 16:07:00 2026", "/sbin/init"),
        ("42", "1001", "Fri Jun 5 06:08:00 2026", "rclone sync /srv s3:bucket")]
    assert [p.ppid for p in got] == ppids
    containers, listed = lin_proc_identity.container_by_pid(lr)
    assert containers == {"42": "kubepods"} and list(listed) == ["1", "42"]


def test_a_user_with_a_space_keeps_its_pid(tmp_path):
    lr = _lr(tmp_path, {"ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt":
                        "jane doe 42 1 0.0 0.3 ? S Tue May 26 16:08:00 2026 sleep 5\n"})
    assert [(p.user, p.pid, p.ppid) for p in _uacps.processes(lr)] == [("jane doe", "42", "1")]


def test_an_empty_new_listing_leaves_the_old_one(tmp_path):
    lr = _lr(tmp_path, {**OLD, "ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt": ""})
    assert len(_uacps.processes(lr)) == 2


def test_a_long_line_of_another_shape_is_quick(tmp_path):
    lr = _lr(tmp_path, {"ps_-eo_user_pid_ppid_pcpu_pmem_tty_stat_lstart_args.txt":
                        "x" + " " * 200_000 + "y\n"})
    start = time.monotonic()
    assert _uacps.processes(lr) == []
    assert time.monotonic() - start < 10


def test_the_process_table_from_the_new_ps(tmp_path):
    _lr(tmp_path, NEW)
    lin_process_network.run(_ctx(tmp_path))
    rows = {r["pid"]: r for r in _read(tmp_path / "out" / "art_process_network.csv")}
    assert (rows["42"]["user"], rows["42"]["start_local"], rows["42"]["command_line"]) == (
        "1001", "2026-06-05 06:08:00", "rclone sync /srv s3:bucket")
    assert rows["42"]["ppid"] == "1"           # from ps: /proc/42/status was not collected


def test_proc_status_is_the_parent_when_it_has_one(tmp_path):
    lr = _lr(tmp_path, NEW)
    for pid, text in (("42", "Name:\trclone\nPPid:\t7\n"), ("1", "Name:\tinit\n")):
        (lr / "process" / "proc" / pid).mkdir(parents=True)
        (lr / "process" / "proc" / pid / "status.txt").write_text(text, encoding="utf-8")
    lin_process_network.run(_ctx(tmp_path))
    rows = {r["pid"]: r for r in _read(tmp_path / "out" / "art_process_network.csv")}
    assert (rows["42"]["ppid"], rows["1"]["ppid"]) == ("7", "0")
    lin_proc_identity.run(_ctx(tmp_path))
    rows = {r["pid"]: r for r in _read(tmp_path / "out" / "art_process_identity.csv")}
    assert (rows["42"]["ppid"], rows["1"]["ppid"]) == ("7", "0")


def test_the_sigma_process_rows_from_the_new_ps(tmp_path):
    from artifact_engine.handlers import lin_sigma
    _lr(tmp_path, NEW)
    rows = lin_sigma._process_rows(tmp_path, tmp_path)
    assert [(r["User"], r["CommandLine"], r["ParentCommandLine"]) for r in rows] == [
        ("root", "/sbin/init", ""), ("1001", "rclone sync /srv s3:bucket", "/sbin/init")]


def test_the_exfil_commands_from_the_new_ps(tmp_path):
    from artifact_engine.handlers import lin_exfil_commands
    _lr(tmp_path, NEW)
    assert ("uac_process", "pid 42 1001", "rclone sync /srv s3:bucket", "") in list(
        lin_exfil_commands._lines(_ctx(tmp_path)))


@pytest.mark.parametrize("files,warned", [(OLD, False), (NEW, False),
                                          ({"ps_-eo_some_later_form.txt": "x\n"}, True)])
def test_a_ps_it_cannot_read_is_said(tmp_path, caplog, files, warned):
    lr = _lr(tmp_path, files)
    (lr / "process" / "proc" / "1").mkdir(parents=True)
    with caplog.at_level(logging.WARNING):
        lin_process_network.run(_ctx(tmp_path, log=logging.getLogger("t")))
    assert ("no `ps` listing" in caplog.text) is warned


ALL = """\
default via 192.0.2.1 dev eth0 proto static metric 100
198.51.100.0/24 dev tun0 table 51820 scope link
default proto static metric 200
	nexthop via 192.0.2.2 dev eth0 weight 1
	nexthop via 192.0.2.3 dev eth1 weight 1
local 192.0.2.10 dev eth0 table local proto kernel scope host src 192.0.2.10
unreachable default dev lo table 5 metric 9
203.0.113.0/24 via inet6 fe80::1 dev eth0
2001:db8::/64 dev eth0 proto kernel metric 256 pref medium
"""
SIX = """\
2001:db8::/64 dev eth0 proto kernel metric 256 pref medium
default via fe80::1 dev eth0 proto ra metric 1024 expires 1700sec pref medium
"""


def test_routes_of_every_table(tmp_path):
    lr = _lr(tmp_path, {"ip_route_show_table_all.txt": ALL,
                        "ip_-6_route_show_table_all.txt": SIX}, "network")
    keys = ("destination_address", "gateway", "device", "type", "table")
    rows = [dict(zip(lin_firewall.ROUTE_HEADER, r)) for r in lin_firewall._all_routes(lr / "network")]
    assert [tuple(r[k] for k in keys) for r in rows] == [
        ("default", "192.0.2.1", "eth0", "unicast", "main"),
        ("198.51.100.0/24", "", "tun0", "unicast", "51820"),
        ("default", "192.0.2.2", "eth0", "unicast", "main"),
        ("default", "192.0.2.3", "eth1", "unicast", "main"),
        ("192.0.2.10", "", "eth0", "local", "local"),
        ("default", "", "lo", "unreachable", "5"),
        ("203.0.113.0/24", "fe80::1", "eth0", "unicast", "main"),
        ("2001:db8::/64", "", "eth0", "unicast", "main"),      # in both listings: once
        ("default", "fe80::1", "eth0", "unicast", "main")]
    assert [r["metric"] for r in rows[2:4]] == ["200", "200"]


V6 = """\
Chain INPUT (policy DROP 0 packets, 0 bytes)
 pkts bytes target     prot opt in     out     source               destination
    7   560 ACCEPT     tcp      *      *       ::/0                 ::/0                 tcp dpt:22
    3   240            all      eth0   *      !2001:db8::7          ::/0
    1    80 DROP       all  --  *      *       ::/0                 ::/0
    2   160 ACCEPT     udp      *      *       ::/0                 ::5054:ff:fe12:3456/::ffff:ffff:ffff:ffff
"""


@pytest.mark.parametrize("name,tool", [("ip6tables_-L_-v_-n.txt", "ip6tables"),
                                       ("iptables_-L_-v_-n.txt", "iptables")])
def test_ip6tables_rules_in_their_own_file_or_the_shared_one(tmp_path, name, tool):
    _lr(tmp_path, {name: V6}, "network")
    lin_firewall.run(_ctx(tmp_path))
    rows = _read(tmp_path / "out" / "art_firewall_rules.csv")
    assert {r["tool"] for r in rows} == {tool}
    assert [(r["target"], r["proto"], r["in"], r["source_address"], r["destination_address"],
             r["extra"]) for r in rows[1:]] == [
        ("ACCEPT", "tcp", "*", "::/0", "::/0", "tcp dpt:22"),
        ("", "all", "eth0", "!2001:db8::7", "::/0", ""),
        ("DROP", "all", "*", "::/0", "::/0", ""),
        ("ACCEPT", "udp", "*", "::/0", "::5054:ff:fe12:3456/::ffff:ffff:ffff:ffff", "")]


def test_ip6tables_nat_in_its_own_file(tmp_path):
    _lr(tmp_path, {"ip6tables_-t_nat_-L_-v_-n.txt": V6.replace("INPUT", "PREROUTING")}, "network")
    lin_firewall.run(_ctx(tmp_path))
    rows = _read(tmp_path / "out" / "art_firewall_rules.csv")
    assert len(rows) == 5 and {(r["tool"], r["table"]) for r in rows} == {("ip6tables", "nat")}
