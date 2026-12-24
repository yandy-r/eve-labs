"""RuleDialect parsing, rendering, selection and registry tests."""

from __future__ import annotations

import textwrap
import unittest
from pathlib import Path
from unittest import mock

from evelab.common.textutil import (
    VlanList,
)
from evelab.localize import dialects
from evelab.localize.dialects import (
    REGISTRY,
    Dialect,
    ParsedConfig,
    PatternRule,
    RenderCtx,
    RuleDialect,
    blocks,
    pick,
    register,
)
from evelab.localize.errors import ConflictError, LocalizeError
from evelab.localize.model import (
    Confidence,
    ConfigText,
    Fact,
    Node,
    TextEdit,
)

from . import realtexts
from .test_dialect_contract import (
    Snippet,
    _sig,
    apply_edits,
    check_snippet,
    check_static,
    make_ct,
    skeleton,
)


class ToyIOS(RuleDialect):
    """IOS-flavoured data-only dialect used to test the engine and the harness."""

    name = "toyios"
    templates = ("toy*", "i86bi_linux_l2-*")
    sniff = (r"^hostname \S+", r"^interface \S+")
    block_style = "indent"
    mask_form = "dotted"
    iface_aliases = {
        "Gi": "GigabitEthernet",
        "Et": "Ethernet",
        "Vl": "Vlan",
        "Lo": "Loopback",
    }
    rules = (
        PatternRule(
            "toy.subif_name",
            r"^interface (?P<v>(?P<parent>\S+?)\.\d+)$",
            "subif_name",
            block="interface",
        ),
        PatternRule("toy.svi_name", r"^interface (?P<v>Vlan\d+)$", "svi_name"),
        PatternRule(
            "toy.encap",
            r"^\s+encapsulation dot1[Qq] (?P<v>\d+)\b",
            "vlan_tag",
            block="interface",
            role="encap_tag",
            negative=("   rd 2:2", " encapsulation isis 2", "ip domain-list 2"),
        ),
        PatternRule(
            "toy.access",
            r"^\s+switchport access vlan (?P<v>\d+)$",
            "vlan_tag",
            block="interface",
            l2=True,
        ),
        PatternRule(
            "toy.native",
            r"^\s+switchport trunk native vlan (?P<v>\d+)$",
            "vlan_tag",
            block="interface",
            role="native_vlan",
        ),
        PatternRule(
            "toy.allowed",
            r"^\s+switchport trunk allowed vlan (?:(?P<add>add) )?(?P<v>\d[\d,\-]*)$",
            "vlan_list",
            block="interface",
            l2=True,
            list_style="ios",
        ),
        PatternRule(
            "toy.allowed_kw",
            r"^\s+switchport trunk allowed vlan (?P<kw>all|none)$",
            "",
            block="interface",
            role="trunk_allowed",
        ),
        PatternRule(
            "toy.mode_trunk",
            r"^\s+switchport mode trunk$",
            "",
            block="interface",
            role="mode_trunk",
        ),
        PatternRule(
            "toy.mode_access",
            r"^\s+switchport mode access$",
            "",
            block="interface",
            role="mode_access",
        ),
        PatternRule(
            "toy.ip",
            r"^\s+ip address (?P<v>IPV4) (?P<mask>MASK)\s*$",
            "ip_host",
            block="interface",
            negative=(" ip address dhcp", " ip addresses 10.1.1.1 255.255.255.0"),
        ),
        PatternRule(
            "toy.dhcp", r"^\s+ip address (?P<v>dhcp)$", "dhcp", block="interface"
        ),
        PatternRule(
            "toy.vrf_default",
            r"^\s+ip route 0\.0\.0\.0 0\.0\.0\.0 (?P<v>IPV4)$",
            "ip_gateway",
            block="vrf",
        ),
        PatternRule("toy.vlan_def", r"^vlan (?P<v>[\d,\-]+)$", "vlan_def"),
        PatternRule(
            "toy.vlan_name",
            r"^\s+name (?P<v>\S+)$",
            "vlan_name",
            block="vlan",
        ),
        PatternRule(
            "toy.dns",
            r"^ip name-server (?:vrf \S+ )?(?P<many>IPV4(?: IPV4)*)\s*$",
            "dns_server",
            negative=(
                "name servers",
                " name servers",
                "vlan 100",
                "ip name-servers 1.1.1.1",
            ),
        ),
        PatternRule(
            "toy.domain",
            r"^ip domain[- ]name (?P<v>\S+)$",
            "domain",
            block="top",
        ),
        PatternRule(
            "toy.desc_label",
            r"^\s+description to (?P<v>[\w-]+): ",
            "label_ref",
            flags=("cosmetic",),
        ),
    )
    secret_rules = (r"^username \S+ .*(?:password|secret) (?:\d )?(?P<s>\S+)",)
    block_starts = None


TOY_TEXT = textwrap.dedent("""\
    hostname b1-sw1
    !
    username admin privilege 15 secret 9 $9$abcdef
    ip domain name netlab.local
    ip name-server 10.100.51.11 10.100.51.12
    !
    vlan 1,100-101,203
    vlan 203
     name servers
    !
    interface GigabitEthernet0/0
     description to c8kv-75: Gi16.2
     no shutdown
     switchport mode trunk
     switchport trunk allowed vlan 203,3101
     switchport trunk allowed vlan add 100
     switchport trunk native vlan 7
    !
    interface GigabitEthernet0/1
     switchport mode access
     switchport access vlan 203
    !
    interface GigabitEthernet16.2
     encapsulation dot1Q 2
     ip address 10.100.2.14 255.255.255.0
    !
    interface Vlan203
     ip address 10.100.203.5 255.255.252.0
     ip address dhcp
    !
    interface GigabitEthernet3/2
     negotiat
    *Dec 28 18:28:00.651: %SYS-5-CONFIG_I: Configured from console by consoleion auto
    !
    interface GigabitEthernet
     no shutdown
    *Dec 29 01:11:44.205: %SYS-5-CONFIG_I: Configured from console by console3/3
     description Management interface
     switchport trunk allowed vlan 203
     ip address 10.1.1.1 255.255.255.0
    !
    vrf context management
      ip route 0.0.0.0 0.0.0.0 10.100.203.1
      rd 2:2
    end
    interface GigabitEthernet9/9
     switchport access vlan 77
    """)


def toy_ct(text: str = TOY_TEXT) -> ConfigText:
    return make_ct(text, "toyios")


class TestRuleDialectParse(unittest.TestCase):
    def setUp(self) -> None:
        self.d = ToyIOS()
        self.parsed = self.d.parse(toy_ct())

    def facts(self, kind: str) -> list[Fact]:
        return [f for f in self.parsed.facts if f.kind == kind]

    def test_contract_self_check(self) -> None:
        self.assertEqual(check_static(self.d), [])

    def test_encap_and_subif(self) -> None:
        (sub,) = self.facts("subif_name")
        self.assertEqual(sub.value, "GigabitEthernet16.2")
        self.assertEqual(sub.iface, "gi16.2")
        self.assertEqual(sub.parent, "gi16")
        encap = [f for f in self.facts("vlan_tag") if f.rule == "toy.encap"]
        self.assertEqual([f.value for f in encap], ["2"])
        self.assertEqual(encap[0].iface, "gi16.2")
        self.assertEqual(encap[0].group, sub.group)
        self.assertEqual(sub.group, "subif:gi16.2")
        self.assertEqual(self.parsed.ifaces["gi16.2"].tag, 2)
        self.assertEqual(self.parsed.ifaces["gi16.2"].parent, "gi16")
        self.assertEqual(self.parsed.ifaces["gi16.2"].mode, "routed")

    def test_small_numbers_never_become_tags(self) -> None:
        values = [(f.line, f.value) for f in self.facts("vlan_tag")]
        self.assertNotIn("2:2", [v for _, v in values])
        self.assertTrue(all(v.isdigit() for _, v in values))

    def test_ip_mask_forms(self) -> None:
        by_value = {f.value: f for f in self.facts("ip_host")}
        f = by_value["10.100.2.14"]
        assert f.mask_span is not None
        self.assertEqual(f.mask_form, "dotted")
        self.assertEqual(TOY_TEXT[f.mask_span.start : f.mask_span.end], "255.255.255.0")
        self.assertEqual(by_value["10.100.203.5"].mask_form, "dotted")

    def test_dhcp(self) -> None:
        self.assertTrue(self.parsed.ifaces["vl203"].dhcp)
        self.assertEqual([f.value for f in self.facts("dhcp")], ["dhcp"])

    def test_many_group_makes_one_fact_per_ip(self) -> None:
        self.assertEqual(
            [f.value for f in self.facts("dns_server")],
            ["10.100.51.11", "10.100.51.12"],
        )

    def test_name_servers_vlan_name_is_not_dns(self) -> None:
        (name,) = self.facts("vlan_name")
        self.assertEqual(name.value, "servers")
        self.assertEqual(name.iface, None)
        self.assertNotIn("servers", [f.value for f in self.facts("dns_server")])

    def test_block_filter(self) -> None:
        (gw,) = self.facts("ip_gateway")
        self.assertEqual(gw.value, "10.100.203.1")
        (dom,) = self.facts("domain")
        self.assertEqual(dom.value, "netlab.local")

    def test_vlan_lists_and_defs(self) -> None:
        lists = {f.value: f for f in self.facts("vlan_list")}
        self.assertIn("203,3101", lists)
        self.assertEqual(lists["203,3101"].list_value, VlanList.parse("203,3101"))
        defs = {f.value for f in self.facts("vlan_def")}
        self.assertEqual(defs, {"1,100-101,203", "203"})

    def test_iface_info(self) -> None:
        trunk = self.parsed.ifaces["gi0/0"]
        self.assertEqual(trunk.mode, "trunk")
        assert trunk.trunk_vlans is not None
        self.assertEqual(trunk.trunk_vlans.vlans(), [100, 203, 3101])  # add merged
        self.assertEqual(trunk.native_vlan, 7)
        access = self.parsed.ifaces["gi0/1"]
        self.assertEqual((access.mode, access.access_vlan), ("access", 203))
        self.assertTrue(self.parsed.is_switch)

    def test_vlan_db_explicit_and_implicit(self) -> None:
        self.assertEqual(
            self.parsed.vlan_db,
            {1, 100, 101, 203, 3101},  # explicit + allowed + svi
        )
        self.assertNotIn(77, self.parsed.vlan_db)  # text after `end`
        self.assertNotIn(7, self.parsed.vlan_db)  # native is not implicit

    def test_text_after_end_ignored(self) -> None:
        self.assertFalse(any(f.value == "77" for f in self.parsed.facts))

    def test_syslog_lines_skipped_and_orphan_block(self) -> None:
        orphans = [f for f in self.parsed.facts if f.orphan]
        self.assertEqual(
            sorted((f.kind, f.value) for f in orphans),
            [("ip_host", "10.1.1.1"), ("vlan_list", "203")],
        )
        for f in orphans:
            self.assertIsNone(f.iface)
            self.assertLessEqual(f.confidence, Confidence.CORRELATED)
        orphan_ifaces = [i for i in self.parsed.ifaces.values() if i.orphan]
        self.assertEqual(len(orphan_ifaces), 1)
        self.assertTrue(orphan_ifaces[0].key.startswith("orphan:"))
        # the spliced syslog line itself never yields facts
        self.assertFalse(
            any(
                "SYS-5" in TOY_TEXT[f.span.start : f.span.end]
                for f in self.parsed.facts
            )
        )

    def test_vlan_db_ignores_orphans(self) -> None:
        # vlan 203 only comes from defs / svi / orphan allowed list
        self.assertIn(203, self.parsed.vlan_db)

    def test_secret(self) -> None:
        (sec,) = self.facts("secret")
        self.assertEqual(sec.value, "$9$abcdef")
        self.assertEqual(sec.flags, frozenset({"secret"}))

    def test_flags_from_rule(self) -> None:
        (label,) = self.facts("label_ref")
        self.assertEqual(label.value, "c8kv-75")
        self.assertEqual(label.flags, frozenset({"cosmetic"}))

    def test_confidence_default(self) -> None:
        clean = [
            f for f in self.parsed.facts if not f.orphan and f.kind != "ipv6_literal"
        ]
        self.assertTrue(all(f.confidence == Confidence.PROVEN for f in clean))

    def test_facts_sorted_and_ids_unique(self) -> None:
        starts = [(f.span.start, f.span.end) for f in self.parsed.facts]
        self.assertEqual(starts, sorted(starts))
        ids = [f.id for f in self.parsed.facts]
        self.assertEqual(len(ids), len(set(ids)))

    def test_ids_stable_across_runs(self) -> None:
        again = self.d.parse(toy_ct())
        self.assertEqual([f.id for f in again.facts], [f.id for f in self.parsed.facts])
        other_node = self.d.parse(make_ct(TOY_TEXT, "toyios", node_id="2"))
        self.assertNotEqual(other_node.facts[0].id, self.parsed.facts[0].id)

    def test_ipv6_literal_facts(self) -> None:
        text = "interface GigabitEthernet0/0\n ipv6 address 2001:db8::1/64\n rd 2:2\n"
        parsed = self.d.parse(make_ct(text, "toyios"))
        v6 = [f for f in parsed.facts if f.kind == "ipv6_literal"]
        self.assertEqual([f.value for f in v6], ["2001:db8::1"])
        self.assertEqual(v6[0].confidence, Confidence.HEURISTIC)

    def test_negative_examples_do_not_match(self) -> None:
        for rule in ToyIOS.rules:
            for neg in rule.negative:
                self.assertIsNone(rule.regex().search(neg), (rule.id, neg))

    def test_empty_and_garbage(self) -> None:
        for text in ("", "\n", "\r\n\r\n", "\x00\x01 binary \xff", "interface\n"):
            parsed = self.d.parse(make_ct(text, "toyios"))
            self.assertIsInstance(parsed, ParsedConfig)

    def test_crlf_gives_same_facts(self) -> None:
        crlf = self.d.parse(make_ct(TOY_TEXT.replace("\n", "\r\n"), "toyios"))
        self.assertEqual(
            [_sig(f) for f in crlf.facts], [_sig(f) for f in self.parsed.facts]
        )
        self.assertEqual(
            [f.value for f in crlf.facts], [f.value for f in self.parsed.facts]
        )

    def test_duplicate_span_kept_once(self) -> None:
        class Dup(RuleDialect):
            name = "dupkind"
            rules = (
                PatternRule("d.a", r"^ip domain-name (?P<v>\S+)$", "domain"),
                PatternRule("d.b", r"^ip domain-name (?P<v>\S+)$", "domain"),
            )

        parsed = Dup().parse(make_ct("ip domain-name a.b\n", "dupkind"))
        self.assertEqual([f.rule for f in parsed.facts], ["d.a"])

    def test_list_parse_failure_is_noted(self) -> None:
        class L(RuleDialect):
            name = "listfail"
            rules = (
                PatternRule(
                    "l.x", r"^vlans (?P<v>\S+)$", "vlan_list", list_style="ios"
                ),
            )

        parsed = L().parse(make_ct("vlans 5-3\nvlans 1,2\n", "listfail"))
        self.assertEqual([f.value for f in parsed.facts], ["1,2"])
        self.assertTrue(any("line 1" in n for n in parsed.notes))


class TestIfaceNames(unittest.TestCase):
    def setUp(self) -> None:
        self.d = ToyIOS()

    def test_iface_key(self) -> None:
        for name, key in (
            ("GigabitEthernet16.2", "gi16.2"),
            ("Gi16.2", "gi16.2"),
            ("Gig16.2", "gi16.2"),
            ("gigabitethernet0/1", "gi0/1"),
            ("Ethernet1/6", "et1/6"),
            ("e0/1", "et0/1"),
            ("Vlan 203", "vl203"),
            ("mgmt0", "mgmt0"),
            ("fxp0.0", "fxp0.0"),
            ("ge-0/0/1.0", "ge-0/0/1.0"),
            ("lan_port1", "lan_port1"),
            ("1/1", "1/1"),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.d.iface_key(name), key)
                self.assertEqual(self.d.iface_key(key), key)  # idempotent

    def test_eve_to_config(self) -> None:
        self.assertEqual(self.d.eve_to_config("Gi16"), ["GigabitEthernet16"])
        self.assertEqual(self.d.eve_to_config("e0/1"), ["Ethernet0/1"])
        self.assertEqual(self.d.eve_to_config("Gi0/0"), ["GigabitEthernet0/0"])
        self.assertEqual(self.d.eve_to_config("port8"), ["port8"])
        self.assertEqual(self.d.eve_to_config("5"), ["5"])

    def test_no_aliases(self) -> None:
        class Plain(RuleDialect):
            name = "plainif"

        p = Plain()
        self.assertEqual(p.iface_key("Port 8"), "port8")
        self.assertEqual(p.eve_to_config("port8"), ["port8"])


class TestScoreAndPick(unittest.TestCase):
    def node(self, template: str = "", image: str = "", name: str = "n") -> Node:
        return Node("1", name, "qemu", template, image, "0", [])

    def test_score_levels(self) -> None:
        d = ToyIOS()
        self.assertEqual(d.score(self.node("toy-router"), ""), 70)
        self.assertEqual(d.score(self.node("toy-router"), "hostname x\n"), 100)
        self.assertEqual(
            d.score(self.node(image="I86BI_LINUX_L2-ADVENTERPRISEK9"), ""), 70
        )
        self.assertEqual(d.score(None, "hostname x\n"), 30)
        self.assertEqual(d.score(None, "hostname x\ninterface Gi0/0\n"), 40)
        self.assertEqual(d.score(None, "nothing here"), 0)
        self.assertEqual(d.score(self.node("other"), ""), 0)

    def test_score_ignores_node_name(self) -> None:
        d = ToyIOS()
        self.assertEqual(
            d.score(self.node("other", name="toy-router"), ""),
            d.score(self.node("other", name="zzz"), ""),
        )

    def _fresh(self):
        return mock.patch.multiple(dialects, _loaded=True)

    def test_pick_highest_score_then_generic_fallback_then_override(self) -> None:
        class A(RuleDialect):
            name = "pick_a"
            templates = ("aaa*",)

        class B(RuleDialect):
            name = "pick_b"
            templates = ("aaa*",)
            sniff = (r"^marker",)

        class G(RuleDialect):
            name = "generic"

        with self._fresh(), mock.patch.dict(REGISTRY, clear=True):
            for cls in (A, B, G):
                register(cls)
            n = self.node("aaa-1")
            self.assertEqual(pick(n, "marker\n").name, "pick_b")  # 100 vs 70
            self.assertEqual(pick(n, "").name, "pick_a")  # tie: name order
            self.assertEqual(pick(self.node("zzz"), "plain").name, "generic")
            self.assertEqual(pick(None, "marker").name, "pick_b")  # sniff-only
            self.assertEqual(pick(n, "marker", override="pick_a").name, "pick_a")
            with self.assertRaises(LocalizeError) as ctx:
                pick(n, "", override="nope")
            self.assertEqual(ctx.exception.code, "UNKNOWN_DIALECT")

    def test_pick_priority_breaks_ties(self) -> None:
        class P1(RuleDialect):
            name = "tie_a"
            templates = ("t*",)

        class P2(RuleDialect):
            name = "tie_b"
            templates = ("t*",)
            priority = 5

        with self._fresh(), mock.patch.dict(REGISTRY, clear=True):
            register(P1)
            register(P2)
            self.assertEqual(pick(self.node("t1"), "").name, "tie_b")

    def test_pick_without_generic_raises(self) -> None:
        with self._fresh(), mock.patch.dict(REGISTRY, clear=True):
            with self.assertRaises(LocalizeError) as ctx:
                pick(self.node("x"), "")
            self.assertEqual(ctx.exception.code, "NO_DIALECT")


class TestRegister(unittest.TestCase):
    def test_register_returns_class_and_stores_instance(self) -> None:
        class R(RuleDialect):
            name = "reg_one"

        with mock.patch.dict(REGISTRY, clear=True):
            self.assertIs(register(R), R)
            self.assertIsInstance(REGISTRY["reg_one"], R)

    def test_same_class_reregisters_different_class_conflicts(self) -> None:
        class R(RuleDialect):
            name = "reg_two"

        class Other(RuleDialect):
            name = "reg_two"

        with mock.patch.dict(REGISTRY, clear=True):
            register(R)
            register(R)  # idempotent
            with self.assertRaises(LocalizeError) as ctx:
                register(Other)
            self.assertEqual(ctx.exception.code, "DIALECT_DUPLICATE")

    def test_nameless_rejected(self) -> None:
        class N(RuleDialect):
            pass

        with mock.patch.dict(REGISTRY, clear=True), self.assertRaises(LocalizeError):
            register(N)

    def test_bad_declarations_fail_at_class_creation(self) -> None:
        with self.assertRaises(ValueError):

            class BadStyle(RuleDialect):
                name = "bad_style"
                block_style = "weird"  # type: ignore[assignment]

        with self.assertRaises(ValueError):

            class BadKind(RuleDialect):
                name = "bad_kind"
                rules = (PatternRule("x.y", r"(?P<v>a)", "no_such_kind"),)

        with self.assertRaises(ValueError):

            class DupId(RuleDialect):
                name = "dup_id"
                rules = (
                    PatternRule("x.y", r"(?P<v>a)", "domain"),
                    PatternRule("x.y", r"(?P<v>b)", "domain"),
                )

    def test_pattern_rule_validation(self) -> None:
        with self.assertRaises(ValueError):
            PatternRule("", r"(?P<v>a)", "domain")
        with self.assertRaises(ValueError):
            PatternRule("x", r"(unclosed", "domain")
        with self.assertRaises(ValueError):
            PatternRule("x", r"abc", "domain")  # no v group
        with self.assertRaises(ValueError):
            PatternRule("x", r"(?P<v>a)", "domain", list_style="bad")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            PatternRule("x", r"abc", "")  # role-only needs a role
        with self.assertRaises(ValueError):
            PatternRule("x", r"(?P<v>a)", "domain", role="bogus")
        PatternRule("x", r"abc", "", role="mode_trunk")  # ok

    def test_ipv4_placeholder_boundaries(self) -> None:
        rx = PatternRule("x", r"^gw (?P<v>IPV4)$", "ip_gateway").regex()
        self.assertTrue(rx.search("gw 172.31.240.1"))
        self.assertFalse(rx.search("gw 172.31.240.1x"))
        self.assertFalse(rx.search("gw 1172.31.240.1.5"))
        m = (
            PatternRule("x", r"^a (?P<v>IPV4)(?P<mask>/\d+)$", "ip_host")
            .regex()
            .search("a 10.1.1.1/24")
        )
        assert m is not None
        self.assertEqual((m.group("v"), m.group("mask")), ("10.1.1.1", "/24"))
        mask_rx = PatternRule("x", r"^a (?P<v>IPV4) (?P<mask>MASK)$", "ip_host").regex()
        self.assertTrue(mask_rx.search("a 10.1.1.1 255.255.255.0"))
        self.assertTrue(mask_rx.search("a 10.1.1.1 /24"))

    def test_placeholders_do_not_touch_lowercase_words(self) -> None:
        rx = PatternRule("x", r"^netmask (?P<v>\S+)$", "domain").regex()
        self.assertTrue(rx.search("netmask foo"))


class TestRender(unittest.TestCase):
    def setUp(self) -> None:
        self.d = ToyIOS()
        self.parsed = self.d.parse(toy_ct())
        self.ctx = RenderCtx(TOY_TEXT)

    def fact(self, kind: str, value: str | None = None) -> Fact:
        for f in self.parsed.facts:
            if f.kind == kind and (value is None or f.value == value):
                return f
        raise AssertionError((kind, value))

    def test_noop_is_empty(self) -> None:
        for f in self.parsed.facts:
            self.assertEqual(self.d.render(f, f.value, self.ctx), [], f.rule)

    def test_value_edit(self) -> None:
        f = self.fact("vlan_tag", "2")
        (e,) = self.d.render(f, "20", self.ctx)
        self.assertEqual(
            (e.start, e.end, e.old, e.new), (f.span.start, f.span.end, "2", "20")
        )

    def test_ip_with_prefix_change_gives_two_edits_in_own_form(self) -> None:
        f = self.fact("ip_host", "10.100.2.14")
        edits = self.d.render(f, "10.200.0.14", RenderCtx(TOY_TEXT, new_prefix=20))
        self.assertEqual([e.new for e in edits], ["10.200.0.14", "255.255.240.0"])
        self.assertEqual([e.old for e in edits], ["10.100.2.14", "255.255.255.0"])
        out = apply_edits(TOY_TEXT, edits)
        self.assertIn(" ip address 10.200.0.14 255.255.240.0\n", out)

    def test_mask_unchanged_prefix_no_edit(self) -> None:
        f = self.fact("ip_host", "10.100.2.14")
        self.assertEqual(
            self.d.render(f, f.value, RenderCtx(TOY_TEXT, new_prefix=24)), []
        )

    def test_prefix_and_netmask_forms(self) -> None:
        class Forms(RuleDialect):
            name = "forms"
            rules = (
                PatternRule("f.slash", r"^addr (?P<v>IPV4)(?P<mask>/\d+)$", "ip_host"),
                PatternRule("f.bare", r"^bare (?P<v>IPV4)/(?P<mask>\d+)$", "ip_host"),
                PatternRule(
                    "f.nm",
                    r"^ifconfig eth0 (?P<v>IPV4) netmask (?P<mask>MASK)$",
                    "ip_host",
                ),
            )

        text = "addr 10.0.0.1/24\nbare 10.0.1.1/24\nifconfig eth0 10.0.2.1 netmask 255.255.255.0\n"
        d = Forms()
        parsed = d.parse(make_ct(text, "forms"))
        forms = {f.rule: f.mask_form for f in parsed.facts}
        self.assertEqual(
            forms, {"f.slash": "prefix", "f.bare": "prefix", "f.nm": "netmask"}
        )
        edits: list[TextEdit] = []
        for f in parsed.facts:
            edits += d.render(f, f.value, RenderCtx(text, new_prefix=16))
        self.assertEqual(
            apply_edits(text, edits),
            "addr 10.0.0.1/16\nbare 10.0.1.1/16\nifconfig eth0 10.0.2.1 netmask 255.255.0.0\n",
        )

    def test_many_group_masks(self) -> None:
        class Many(RuleDialect):
            name = "manymask"
            rules = (PatternRule("m.x", r"^net (?P<many>.+)$", "ip_host"),)

        text = "net 10.0.0.0/8 10.1.0.0 255.255.0.0\n"
        parsed = Many().parse(make_ct(text, "manymask"))
        self.assertEqual([f.value for f in parsed.facts], ["10.0.0.0", "10.1.0.0"])
        self.assertEqual([f.mask_form for f in parsed.facts], ["prefix", "dotted"])

    def test_stale_fact_refused(self) -> None:
        f = self.fact("vlan_tag", "2")
        with self.assertRaises(ConflictError) as ctx:
            self.d.render(f, "20", RenderCtx("#" + TOY_TEXT))
        self.assertEqual(ctx.exception.code, "STALE_FACT")

    def test_value_validation(self) -> None:
        for kind, bad in (
            ("ip_host", "999.1.1.1"),
            ("ip_host", "abc"),
            ("vlan_tag", "x"),
            ("vlan_tag", "5000"),
        ):
            f = self.fact(kind)
            with (
                self.subTest(kind=kind, bad=bad),
                self.assertRaises(LocalizeError) as ctx,
            ):
                self.d.render(f, bad, self.ctx)
            self.assertEqual(ctx.exception.code, "BAD_VALUE")
        lst = self.fact("vlan_list", "203,3101")
        with self.assertRaises(LocalizeError):
            self.d.render(lst, "1,,x", self.ctx)

    def test_list_edit_via_vlanlist(self) -> None:
        f = self.fact("vlan_list", "203,3101")
        assert f.list_value is not None
        new = f.list_value.replace({203: 20}).render()
        (e,) = self.d.render(f, new, self.ctx)
        self.assertIn(
            " switchport trunk allowed vlan 20,3101\n", apply_edits(TOY_TEXT, [e])
        )

    def test_swap_edits_apply_in_one_pass(self) -> None:
        text = " encapsulation dot1Q 2\n encapsulation dot1Q 3\n"
        parsed = self.d.parse(make_ct("interface Gi0.2\n" + text, "toyios"))
        tags = [f for f in parsed.facts if f.kind == "vlan_tag"]
        full = "interface Gi0.2\n" + text
        edits = []
        for f, new in zip(tags, ("3", "2"), strict=True):
            edits += self.d.render(f, new, RenderCtx(full))
        self.assertEqual(
            apply_edits(full, edits),
            "interface Gi0.2\n encapsulation dot1Q 3\n encapsulation dot1Q 2\n",
        )


class TestRealConfigs(unittest.TestCase):
    def test_toy_dialect_parses_real_ios_without_error(self) -> None:
        d = ToyIOS()
        n = 0
        for _, text in realtexts.sections("vxlan_evpn_multi-site_with_backbone"):
            parsed = d.parse(make_ct(text, "toyios"))
            for f in parsed.facts:
                self.assertEqual(text[f.span.start : f.span.end], f.value)
            n += len(parsed.facts)
        self.assertGreater(n, 100)


SIDECARS = Path(__file__).resolve().parents[3] / "labs" / "datacenter" / "cisco"


class ToyForti(RuleDialect):
    """Forti-flavoured toy: vlan interfaces inside ``edit`` with a parent."""

    name = "toyforti"
    block_style = "fortios"
    iface_block_kinds = ("edit:system interface",)
    block_parent_re = r"^\s*set interface \"?(?P<parent>[^\"\s]+)\"?"
    subif_re = None
    rules = (
        PatternRule(
            "tf.vlanid",
            r"^\s+set vlanid (?P<v>\d+)$",
            "vlan_tag",
            block="edit:system interface",
            role="encap_tag",
            negative=("    edit 2", "set ike-version 2", "set community 204:204"),
        ),
        PatternRule(
            "tf.ip",
            r"^\s+set ip (?P<v>IPV4) (?P<mask>MASK)$",
            "ip_host",
            block="edit:system interface",
        ),
        PatternRule(
            "tf.dns",
            r"^\s+set (?:primary|secondary) (?P<v>IPV4)$",
            "dns_server",
            block="system dns",
        ),
        PatternRule(
            "tf.health",
            r"^\s+set server (?P<many>.+)$",
            "probe_target",
            block="edit:system link-monitor",
        ),
    )


@unittest.skipUnless(SIDECARS.is_dir(), "lab sidecars not present")
class TestRealSidecars(unittest.TestCase):
    def read(self, rel: str) -> str:
        path = SIDECARS / rel
        if not path.exists():
            self.skipTest(f"{rel} missing")
        return path.read_bytes().decode("utf-8")

    FGT = "vxlan_evpn_multi-site_sdwan_only_cfgs/7_dc1-fgt1.txt"

    def test_forti_vlan_interface_parent_and_tag(self) -> None:
        text = self.read(self.FGT)
        d = ToyForti()
        parsed = d.parse(make_ct(text, "toyforti"))
        tags = {
            (f.iface, f.value, f.parent) for f in parsed.facts if f.kind == "vlan_tag"
        }
        self.assertIn(("oob-mgmt", "3", "port8"), tags)
        # lab rework 32d9b62: one wan leg per provider (VLAN 3201/3202)
        self.assertIn(("wan1-bgw1", "3201", "port1"), tags)
        self.assertIn(("wan2-bgw2", "3202", "port2"), tags)
        self.assertIn(("t1-bgw1", "3101", "port1"), tags)
        self.assertEqual(parsed.ifaces["oob-mgmt"].parent, "port8")
        self.assertEqual(parsed.ifaces["oob-mgmt"].tag, 3)
        # `edit 2`-style small numbers and the physical ports never become tags
        self.assertTrue(
            all(
                f.span.end - f.span.start <= 4
                for f in parsed.facts
                if f.kind == "vlan_tag"
            )
        )
        ips = {f.value: f for f in parsed.facts if f.kind == "ip_host"}
        self.assertEqual(ips["10.100.204.31"].iface, "oob-mgmt")
        self.assertEqual(ips["10.100.204.31"].mask_form, "dotted")
        self.assertEqual(ips["169.13.7.2"].parent, "port1")

    def test_forti_contract_roundtrip(self) -> None:
        text = self.read(self.FGT)
        d = ToyForti()
        sn = Snippet("fgt", text, skeleton(d, text), Path("fgt.txt"))
        self.assertEqual(check_snippet(d, sn), [])

    def test_forti_dns_is_block_scoped(self) -> None:
        text = self.read(self.FGT)
        parsed = ToyForti().parse(make_ct(text, "toyforti"))
        dns = [f for f in parsed.facts if f.kind == "dns_server"]
        for f in dns:
            self.assertIn("config system dns", text[: f.span.start])

    def test_all_forti_sidecars_split(self) -> None:
        for path in sorted(SIDECARS.glob("*_cfgs/*fgt*.txt")):
            text = path.read_bytes().decode("utf-8")
            lay = blocks.split(text, "fortios")
            self.assertTrue(
                any(b.kind == "edit:system interface" for b in lay.blocks), path.name
            )
            for b in lay.blocks:
                self.assertTrue(b.start <= b.end <= len(text))

    def test_linux_heredoc_resolv_conf(self) -> None:
        text = self.read(
            "vxlan_evpn_multi-site_with_backbone_dmvpn_cfgs/33_dc1-srv33.txt"
        )
        lay = blocks.split(text, "flat")
        res = [b for b in lay.blocks if b.kind == "heredoc:/etc/resolv.conf"]
        self.assertEqual(len(res), 1)
        body = [lay.text[ln.start : ln.end] for ln in lay.lines if res[0] in ln.chain]
        self.assertTrue(any(ln.startswith("nameserver 1.1.1.1") for ln in body))
        self.assertTrue(any(ln.startswith("search ") for ln in body))

    def test_f5_sidecar_is_flat_without_blocks(self) -> None:
        text = self.read("vxlan_evpn_multi-site_sdwan_only_cfgs/38_dc1-f5-1.txt")
        lay = blocks.split(text, "flat")
        self.assertEqual(lay.blocks, [])
        self.assertTrue(all(ln.chain == () for ln in lay.lines))
        self.assertEqual(len(lay.lines), len(text.splitlines()))

    def test_f5_replace_all_with_via_many(self) -> None:
        class F5(RuleDialect):
            name = "toyf5"
            block_style = "flat"
            rules = (
                PatternRule(
                    "f5.dns",
                    r"^tmsh modify sys dns name-servers replace-all-with \{ (?P<many>[^}]*) \}",
                    "dns_server",
                    anchored_keywords=("name-servers replace-all-with",),
                ),
                PatternRule(
                    "f5.mgmt",
                    r"^tmsh create sys management-ip (?P<v>IPV4)(?P<mask>/\d+)$",
                    "ip_host",
                ),
            )

        text = self.read("vxlan_evpn_multi-site_sdwan_only_cfgs/38_dc1-f5-1.txt")
        parsed = F5().parse(make_ct(text, "toyf5"))
        self.assertEqual(
            [(f.kind, f.value) for f in parsed.facts],
            [
                ("ip_host", "10.100.203.38"),
                ("dns_server", "1.1.1.1"),
                ("dns_server", "1.0.0.1"),
            ],
        )
        self.assertEqual(parsed.facts[0].mask_form, "prefix")


class TestLoadBuiltin(unittest.TestCase):
    def test_load_builtin_is_idempotent_and_tolerates_missing_modules(self) -> None:
        with mock.patch.dict(REGISTRY), mock.patch.object(dialects, "_loaded", False):
            dialects.load_builtin()
            first = dict(REGISTRY)
            dialects.load_builtin()
            self.assertEqual(dict(REGISTRY), first)

    def test_names_and_get(self) -> None:
        self.assertEqual(dialects.names(), sorted(REGISTRY))
        with self.assertRaises(LocalizeError):
            dialects.get("definitely-not-registered")

    def test_every_registered_dialect_is_a_dialect(self) -> None:
        for name, d in REGISTRY.items():
            self.assertEqual(d.name, name)
            self.assertIsInstance(d, Dialect)
