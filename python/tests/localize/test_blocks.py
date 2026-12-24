"""Block layouts and source offsets across configuration styles."""

from __future__ import annotations

import textwrap
import unittest

from evelab.localize.dialects import (
    PatternRule,
    RuleDialect,
    base,
    blocks,
)

from . import realtexts
from .test_dialect_contract import make_ct


def kinds(layout: blocks.Layout) -> list[tuple[str, str, bool]]:
    return [(b.kind, b.name, b.orphan) for b in layout.blocks]


class TestBlocksIndent(unittest.TestCase):
    def test_basic_blocks_and_chain(self) -> None:
        text = "hostname x\n!\ninterface Gi0/0\n ip address 1.1.1.1 255.0.0.0\n!\nvlan 10\n name a\nip route 0.0.0.0 0.0.0.0 1.1.1.2\n"
        lay = blocks.split(text, "indent")
        self.assertEqual(
            kinds(lay), [("interface", "Gi0/0", False), ("vlan", "10", False)]
        )
        chain = {ln.no: [b.kind for b in ln.chain] for ln in lay.lines}
        self.assertEqual(chain[1], [])
        self.assertEqual(chain[3], ["interface"])  # header is inside its block
        self.assertEqual(chain[4], ["interface"])
        self.assertEqual(chain[5], [])  # "!" ends it
        self.assertEqual(chain[7], ["vlan"])
        self.assertEqual(chain[8], [])
        iface = lay.blocks[0]
        self.assertEqual(
            text[iface.start : iface.end],
            "interface Gi0/0\n ip address 1.1.1.1 255.0.0.0",
        )
        self.assertEqual(iface.header_line, 3)
        assert iface.name_span is not None
        self.assertEqual(text[iface.name_span.start : iface.name_span.end], "Gi0/0")
        self.assertEqual(iface.path, "interface/Gi0/0")

    def test_blank_lines_do_not_end_blocks_nxos_style(self) -> None:
        text = "interface mgmt0\n  ip address 1.1.1.1/24\n\n  no shutdown\n\ninterface Ethernet1/1\n"
        lay = blocks.split(text, "indent")
        self.assertEqual([b.name for b in lay.blocks], ["mgmt0", "Ethernet1/1"])
        self.assertEqual(
            text[lay.blocks[0].start : lay.blocks[0].end],
            "interface mgmt0\n  ip address 1.1.1.1/24\n\n  no shutdown",
        )

    def test_vrf_router_and_interface_range(self) -> None:
        text = "vrf context management\n  ip route 0.0.0.0/0 1.1.1.1\nrouter bgp 65001\n neighbor 1.1.1.1\nip vrf FOO\ninterface range gi0/1 - 2\n"
        lay = blocks.split(text, "indent")
        self.assertEqual(
            [(b.kind, b.name) for b in lay.blocks],
            [
                ("vrf", "management"),
                ("router bgp", "65001"),
                ("vrf", "FOO"),
                ("interface range", ""),
            ],
        )
        self.assertFalse(any(b.orphan for b in lay.blocks))

    def test_orphan_headers(self) -> None:
        for header in (
            "interface GigabitEthernet",
            "interface",
            "interface Vlan",
            "interface Gi0/",
        ):
            with self.subTest(header=header):
                lay = blocks.split(f"{header}\n no shutdown\n", "indent")
                self.assertEqual(len(lay.blocks), 1)
                self.assertTrue(lay.blocks[0].orphan)
        lay = blocks.split("interface Loopback0\n", "indent")
        self.assertFalse(lay.blocks[0].orphan)

    def test_syslog_splice_skipped_and_block_continues(self) -> None:
        text = (
            "interface Gi0/1\n negotiat\n"
            "*Dec 28 18:28:00.651: %SYS-5-CONFIG_I: Configured from console by consoleion auto\n"
            " switchport access vlan 5\n!\n"
        )
        lay = blocks.split(text, "indent")
        skipped = [ln for ln in lay.lines if ln.skip]
        self.assertEqual([(ln.no, ln.skip) for ln in skipped], [(3, "syslog")])
        self.assertEqual(
            [b.kind for b in lay.lines[3].chain], ["interface"]
        )  # still in block
        self.assertEqual(len(lay.blocks), 1)

    def test_text_after_end_ignored(self) -> None:
        lay = blocks.split(
            "interface Gi0/1\n shutdown\nend\ninterface Gi0/2\n shutdown\n", "indent"
        )
        self.assertEqual([b.name for b in lay.blocks], ["Gi0/1"])
        self.assertEqual(
            [ln.skip for ln in lay.lines], [None, None, None, "after-end", "after-end"]
        )

    def test_crlf_offsets_and_line_ends(self) -> None:
        text = "interface Gi0/1\r\n shutdown\r\n!\r\nvlan 10\r\n"
        lay = blocks.split(text, "indent")
        first = lay.lines[0]
        self.assertEqual(text[first.start : first.end], "interface Gi0/1")
        self.assertEqual([b.name for b in lay.blocks], ["Gi0/1", "10"])
        self.assertEqual(
            text[lay.blocks[0].start : lay.blocks[0].end],
            "interface Gi0/1\r\n shutdown",
        )

    def test_no_trailing_newline_and_empty(self) -> None:
        lay = blocks.split("interface Gi0/1\n shutdown", "indent")
        self.assertEqual(lay.lines[-1].end, len("interface Gi0/1\n shutdown"))
        self.assertEqual(blocks.split("", "indent").lines, [])
        self.assertEqual(len(blocks.split("\n\n", "indent").lines), 2)

    def test_custom_starts(self) -> None:
        lay = blocks.split(
            "policy X\n a\n", "indent", starts=(("policy", r"policy (?P<name>\S+)"),)
        )
        self.assertEqual(kinds(lay), [("policy", "X", False)])

    def test_line_at_and_block_lines(self) -> None:
        text = "interface Gi0/1\n shutdown\nvlan 3\n"
        lay = blocks.split(text, "indent")
        ln = lay.line_at(text.index("shutdown"))
        assert ln is not None
        self.assertEqual(ln.no, 2)
        self.assertEqual([x.no for x in lay.block_lines(lay.blocks[0])], [1, 2])
        self.assertEqual(
            lay.text[lay.lines[0].start : lay.lines[0].end], "interface Gi0/1"
        )


class TestBlocksFortios(unittest.TestCase):
    TEXT = textwrap.dedent("""\
        config system interface
            edit "port8"
                set vdom "root"
                set ip 10.100.51.8 255.255.255.0
            next
            edit "oob-mgmt"
                set vlanid 203
                set interface "port8"
                config secondaryip
                    edit 1
                        set ip 10.9.9.9 255.255.255.0
                    next
                end
            next
        end
        config system dns
            set primary 10.100.51.11
        end
        config system ntp
            config ntpserver
                edit 1
                    set server "pool.ntp.org"
        """)

    def test_stack_paths_and_kinds(self) -> None:
        lay = blocks.split(self.TEXT, "fortios")
        got = [(b.kind, b.name, b.path) for b in lay.blocks]
        self.assertEqual(
            got[:5],
            [
                ("system interface", "system interface", "system interface"),
                ("edit:system interface", "port8", "system interface/port8"),
                ("edit:system interface", "oob-mgmt", "system interface/oob-mgmt"),
                ("secondaryip", "secondaryip", "system interface/oob-mgmt/secondaryip"),
                ("edit:secondaryip", "1", "system interface/oob-mgmt/secondaryip/1"),
            ],
        )
        self.assertIn("system dns", [b.kind for b in lay.blocks])

    def test_lines_know_their_edit(self) -> None:
        lay = blocks.split(self.TEXT, "fortios")
        by_text = {
            lay.text[ln.start : ln.end].strip(): [b.kind for b in ln.chain]
            for ln in lay.lines
        }
        self.assertEqual(by_text["set vlanid 203"][-1], "edit:system interface")
        self.assertEqual(by_text["set primary 10.100.51.11"], ["system dns"])
        self.assertEqual(
            by_text["set ip 10.9.9.9 255.255.255.0"][-1], "edit:secondaryip"
        )
        self.assertIn("edit:system interface", by_text["set ip 10.9.9.9 255.255.255.0"])
        self.assertEqual(by_text["next"][-1], "edit:system interface")

    def test_edit_name_span_excludes_quotes(self) -> None:
        lay = blocks.split(self.TEXT, "fortios")
        blk = lay.blocks[2]
        assert blk.name_span is not None
        self.assertEqual(self.TEXT[blk.name_span.start : blk.name_span.end], "oob-mgmt")

    def test_missing_next_and_truncated_tolerated(self) -> None:
        lay = blocks.split(self.TEXT, "fortios")
        ntp = [b for b in lay.blocks if b.kind == "edit:ntpserver"]
        self.assertEqual(len(ntp), 1)  # truncated at EOF, still closed
        lay2 = blocks.split("config a\nedit 1\nedit 2\nend\nend\nnext\n", "fortios")
        self.assertEqual([b.name for b in lay2.blocks], ["a", "1", "2"])

    def test_block_end_covers_content(self) -> None:
        lay = blocks.split(self.TEXT, "fortios")
        blk = lay.blocks[2]
        self.assertTrue(self.TEXT[blk.start : blk.end].endswith("next"))


class TestBlocksBrace(unittest.TestCase):
    TEXT = textwrap.dedent("""\
        system {
            name-server {
                10.100.51.11;
            }
            host-name "a { b";  # comment {
        }
        interfaces {
            fxp0 {
                unit 0 {
                    family inet {
                        address 10.100.51.5/20;
                    }
                }
            }
            ge-0/0/3 { unit 1240 { vlan-id 1240; } }
        }""")

    def test_paths(self) -> None:
        lay = blocks.split(self.TEXT, "brace")
        paths = [b.path for b in lay.blocks]
        self.assertIn("system/name-server", paths)
        self.assertIn("interfaces/fxp0/unit 0/family inet", paths)
        self.assertIn("interfaces/ge-0/0/3/unit 1240", paths)

    def test_lines_in_block(self) -> None:
        lay = blocks.split(self.TEXT, "brace")
        by = {lay.text[ln.start : ln.end].strip(): ln for ln in lay.lines}
        self.assertEqual(
            by["address 10.100.51.5/20;"].chain[-1].path,
            "interfaces/fxp0/unit 0/family inet",
        )
        self.assertEqual(
            [b.path for b in by["10.100.51.11;"].chain],
            ["system", "system/name-server"],
        )
        self.assertEqual(
            [b.path for b in by['host-name "a { b";  # comment {'].chain], ["system"]
        )
        self.assertEqual(by["}"].chain[0].path, "interfaces")

    def test_header_line_inside_block_and_name_span(self) -> None:
        lay = blocks.split(self.TEXT, "brace")
        blk = next(b for b in lay.blocks if b.path == "interfaces/fxp0")
        hdr = lay.lines[blk.header_line - 1]
        self.assertIn(blk, hdr.chain)
        assert blk.name_span is not None
        self.assertEqual(self.TEXT[blk.name_span.start : blk.name_span.end], "fxp0")

    def test_unbalanced_tolerated(self) -> None:
        lay = blocks.split("a {\n b {\n c;\n", "brace")
        self.assertEqual([b.path for b in lay.blocks], ["a", "a/b"])
        lay = blocks.split("}\n}\nx;\n", "brace")
        self.assertEqual(lay.blocks, [])

    def test_block_comment_braces_ignored(self) -> None:
        lay = blocks.split("a {\n /* } */ x;\n}\n", "brace")
        self.assertEqual(len(lay.blocks), 1)
        self.assertEqual([b.path for b in lay.lines[1].chain], ["a"])


class TestBlocksFlat(unittest.TestCase):
    TEXT = textwrap.dedent("""\
        #!/bin/sh
        ip addr add 10.100.51.5/24 dev eth0
        cat << EOF > /etc/resolv.conf
        search netlab.local
        nameserver 10.100.51.11
        EOF
        cat > /etc/hosts <<'END'
        127.0.0.1 localhost
        END
        echo done | tee -a /tmp/log <<-EOT
        x
        EOT
        route add default gw 10.100.51.1
        """)

    def test_heredocs(self) -> None:
        lay = blocks.split(self.TEXT, "flat")
        self.assertEqual(
            [b.kind for b in lay.blocks],
            ["heredoc:/etc/resolv.conf", "heredoc:/etc/hosts", "heredoc:/tmp/log"],
        )
        by = {
            lay.text[ln.start : ln.end]: [b.kind for b in ln.chain] for ln in lay.lines
        }
        self.assertEqual(by["nameserver 10.100.51.11"], ["heredoc:/etc/resolv.conf"])
        self.assertEqual(by["EOF"], ["heredoc:/etc/resolv.conf"])
        self.assertEqual(by["ip addr add 10.100.51.5/24 dev eth0"], [])
        self.assertEqual(by["route add default gw 10.100.51.1"], [])

    def test_unterminated_heredoc_runs_to_eof(self) -> None:
        lay = blocks.split("cat <<EOF >/etc/x\na\nb\n", "flat")
        self.assertEqual(len(lay.blocks), 1)
        self.assertEqual([len(ln.chain) for ln in lay.lines], [1, 1, 1])

    def test_heredoc_without_target(self) -> None:
        lay = blocks.split("python3 - <<PY\nprint(1)\nPY\n", "flat")
        self.assertEqual([b.kind for b in lay.blocks], ["heredoc"])

    def test_rule_block_matching_for_heredoc(self) -> None:
        lay = blocks.split(self.TEXT, "flat")
        ns = next(
            ln
            for ln in lay.lines
            if lay.text[ln.start : ln.end].startswith("nameserver")
        )
        self.assertTrue(base.rule_applies("heredoc:/etc/resolv.conf", ns.chain))
        self.assertTrue(base.rule_applies("heredoc", ns.chain))
        self.assertTrue(base.rule_applies("heredoc:*", ns.chain))
        self.assertFalse(base.rule_applies("heredoc:/etc/hosts", ns.chain))
        self.assertFalse(base.rule_applies("top", ns.chain))
        self.assertTrue(base.rule_applies(None, ns.chain))


class TestBlocksHtml(unittest.TestCase):
    def test_only_text_nodes_are_lines(self) -> None:
        html = '<div style="width:203px"><p>10.100.51.1</p>\n<svg><text>203</text></svg>\n<b>VLAN 3</b></div>'
        lay = blocks.split(html, "html")
        texts = [lay.text[ln.start : ln.end] for ln in lay.lines]
        self.assertEqual(texts, ["10.100.51.1", "VLAN 3"])
        self.assertEqual([ln.no for ln in lay.lines], [1, 3])
        self.assertEqual(lay.blocks, [])

    def test_multiline_text_node(self) -> None:
        html = "<p>a 1.1.1.1\r\nb 2.2.2.2\n\n c</p>"
        lay = blocks.split(html, "html")
        self.assertEqual(
            [lay.text[ln.start : ln.end] for ln in lay.lines],
            ["a 1.1.1.1", "b 2.2.2.2", " c"],
        )

    def test_rules_in_html_style_only_see_text(self) -> None:
        class Html(RuleDialect):
            name = "htmltoy"
            block_style = "html"
            rules = (PatternRule("h.ip", r"(?P<many>IPV4)", "ip_host"),)

        html = '<a title="10.9.9.9">10.1.1.1</a><style>.x{ip:10.8.8.8}</style>'
        parsed = Html().parse(make_ct(html, "htmltoy"))
        self.assertEqual([f.value for f in parsed.facts], ["10.1.1.1"])


class TestBlocksMisc(unittest.TestCase):
    def test_unknown_style(self) -> None:
        with self.assertRaises(ValueError):
            blocks.split("x", "yaml")

    def test_iter_lines(self) -> None:
        self.assertEqual(
            list(blocks.iter_lines("a\r\nb\n\nc")),
            [(1, 0, 1), (2, 3, 4), (3, 5, 5), (4, 6, 7)],
        )
        self.assertEqual(list(blocks.iter_lines("")), [])


# --------------------------------------------------------------------------- #
# real data: block parsers on the decoded configs
# --------------------------------------------------------------------------- #


class TestBlocksRealData(unittest.TestCase):
    def check_layout(self, text: str, style: str) -> blocks.Layout:
        lay = blocks.split(text, style)
        prev_end = -1
        for ln in lay.lines:
            self.assertGreaterEqual(ln.start, prev_end)
            self.assertLessEqual(ln.start, ln.end)
            self.assertNotIn("\n", text[ln.start : ln.end])
            prev_end = ln.end
        for b in lay.blocks:
            self.assertLessEqual(b.start, b.end)
            self.assertLessEqual(b.end, len(text))
        return lay

    def test_all_sections_all_styles(self) -> None:
        count = 0
        for name in (
            "vxlan_evpn_multi-site_sdwan_only",
            "vxlan_evpn_multi-site_with_backbone",
            "vxlan_evpn_multi-site_junos",
            "azure_asa_vpn",
            "lab1-ei-v01",
            "cisco_nexus_9000v_vpc_concept_lab",
        ):
            for _header, text in realtexts.sections(name):
                for style in blocks.STYLES:
                    self.check_layout(text, style)
                count += 1
        self.assertGreater(count, 20)

    def test_backbone_orphan_interface_and_syslog(self) -> None:
        found_orphan = found_syslog = False
        for _, text in realtexts.sections("vxlan_evpn_multi-site_with_backbone"):
            lay = self.check_layout(text, "indent")
            found_orphan |= any(b.orphan for b in lay.blocks)
            found_syslog |= any(ln.skip == "syslog" for ln in lay.lines)
            for b in lay.blocks:
                if b.orphan:
                    self.assertEqual(b.kind, "interface")
        self.assertTrue(found_orphan, "backbone dump has a truncated interface header")
        self.assertTrue(found_syslog)

    def test_clean_sections_have_no_orphans(self) -> None:
        for header, text in realtexts.sections("vxlan_evpn_multi-site_sdwan_only"):
            lay = blocks.split(text, "indent")
            self.assertFalse(any(b.orphan for b in lay.blocks), header)

    def test_nxos_interface_blocks(self) -> None:
        for header, text in realtexts.sections("vxlan_evpn_multi-site_sdwan_only"):
            lay = blocks.split(text, "indent")
            names = [b.name for b in lay.blocks if b.kind == "interface"]
            if "dc1-leaf2" in header:
                self.assertIn("mgmt0", names)
                self.assertIn("Ethernet1/1", names)

    def test_junos_paths(self) -> None:
        paths: set[str] = set()
        for _, text in realtexts.sections("vxlan_evpn_multi-site_junos"):
            paths.update(b.path for b in blocks.split(text, "brace").blocks)
        self.assertTrue(
            any(p.startswith("interfaces/") and "/unit " in p for p in paths)
        )

    def test_fortios_blocks_on_forti_sidecar_like_text(self) -> None:
        forti = [
            t
            for h, t in realtexts.sections("vxlan_evpn_multi-site_sdwan_only")
            + realtexts.sections("azure_asa_vpn")
            if "config system interface" in t
        ]
        for text in forti:
            lay = blocks.split(text, "fortios")
            self.assertTrue(any(b.kind == "edit:system interface" for b in lay.blocks))
