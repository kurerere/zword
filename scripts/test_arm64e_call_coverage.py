from importlib import import_module
from pathlib import Path
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parent))
coverage = import_module("verify-arm64e-call-coverage")

CALL, BRANCH, STORE = coverage.CALL, coverage.BRANCH, coverage.STORE
RETURN = coverage.JOIN + 8
# One origin per instruction, and origin 0 for tokens without a source.
ADDRESSES = [CALL, BRANCH, STORE, RETURN]
SSA = {"instructions": [[address] for address in ADDRESSES],
       "origins": [[]] + [[index] for index in range(len(ADDRESSES))]}


def line(text, *tokens, call=False):
    """A pseudocode line whose tokens are (substring, instruction address or None)."""
    row = {"text": text, "tokens": []}
    position = 0
    for word, address in tokens:
        start = text.index(word, position)
        position = start + len(word)
        origin = 0 if address is None else ADDRESSES.index(address) + 1
        row["tokens"].append([start, len(word), 0, origin, 0])
    if call:
        row["call_sites"] = [{"address": hex(CALL), "bytes": "06000094", "indirect": False,
                              "size": 4, "tail": False}]
    return row


def function(signature="uint64_t main(uint64_t *x0, uint64_t x1) {",
             store="*x0 = v2;", store_address=STORE, before=(), braces=False):
    # The token that precedes the destination register: `*` or `*(uint64_t*)`.
    deref = store[:max(store.find("x0"), store.find("x1"), 1)]
    lines = [
        line("// assumes: aapcs64 at 1 call with inferred arguments"),
        line(signature),
        *before,
        line("    uint64_t v1 = leaf(x1) /* arguments inferred */;", ("leaf", CALL), call=True),
        line("    uint64_t v2 = __result_x21();", ("v2", CALL), ("__result_x21()", CALL)),
    ]
    if braces:
        lines += [line("    if (v2 != 0) {", ("if", BRANCH)),
                  line("        " + store, (deref, store_address)),
                  line("    }")]
    else:
        lines.append(line("    if (v2 != 0) " + store, ("if", BRANCH), (deref, store_address)))
    return lines + [line("    return v1;", ("return", RETURN)), line("}")]


class GuardedResultStoreTests(unittest.TestCase):
    def accepted(self, **arguments):
        return coverage.guarded_result_store(function(**arguments), SSA)

    def test_typed_parameter_store_is_accepted(self):
        self.assertTrue(self.accepted())
        self.assertTrue(self.accepted(braces=True))
        self.assertTrue(self.accepted(signature="uint64_t main(uint64_t* x0) {"))

    def test_cast_store_is_accepted_with_or_without_a_typed_parameter(self):
        cast = "*(uint64_t*)x0 = v2;"
        self.assertTrue(self.accepted(store=cast))
        self.assertTrue(self.accepted(store=cast, signature="uint64_t main(uint64_t x0, uint64_t x1) {"))
        self.assertTrue(self.accepted(store=cast, signature="uint64_t main() {", braces=True))

    def test_bare_store_needs_the_64_bit_pointer_in_the_signature(self):
        for signature in ("uint64_t main(uint64_t x0, uint64_t x1) {",
                          "uint64_t main(uint32_t *x0, uint64_t x1) {",
                          "uint64_t main(uint8_t *x0, uint64_t x1) {",
                          "uint64_t main(void *x0, uint64_t x1) {",
                          "uint64_t main(uint64_t **x0, uint64_t x1) {",
                          "uint64_t main(uint64_t x1, uint64_t *x0) {",
                          "uint64_t main(uint64_t *x00, uint64_t x1) {",
                          "uint64_t main() {",
                          "// uint64_t main(uint64_t *x0, uint64_t x1)"):
            with self.subTest(signature=signature):
                self.assertFalse(self.accepted(signature=signature))

    def test_bare_store_is_refused_when_x0_is_named_before_the_store(self):
        for extra in ("    uint8_t *x0 = (uint8_t*)x1;", "    x0 = x1;", "    uint32_t *x0;"):
            with self.subTest(extra=extra):
                self.assertFalse(self.accepted(before=(line(extra),)))
                self.assertTrue(self.accepted(before=(line(extra),), store="*(uint64_t*)x0 = v2;"))
        second = line("uint64_t other(uint64_t *x0) {")
        self.assertFalse(self.accepted(before=(second,)))

    def test_other_widths_and_destinations_are_refused(self):
        for store in ("*(uint32_t*)x0 = v2;", "*(uint8_t*)x0 = v2;", "*x1 = v2;", "x0 = v2;",
                      "**x0 = v2;", "*x0 = v1;", "*x0 = 7;", "*(x0 + 8) = v2;", "x0[1] = v2;"):
            with self.subTest(store=store):
                self.assertFalse(self.accepted(store=store))

    def test_dereference_must_cite_the_store_instruction(self):
        for address in (None, CALL, BRANCH, RETURN):
            with self.subTest(address=address):
                self.assertFalse(self.accepted(store_address=address))
                self.assertFalse(self.accepted(store="*(uint64_t*)x0 = v2;", store_address=address))

    def test_guard_and_result_must_cite_their_instructions(self):
        lines = function()
        lines[4]["tokens"][0][3] = ADDRESSES.index(STORE) + 1
        self.assertFalse(coverage.guarded_result_store(lines, SSA))
        lines = function()
        lines[3]["tokens"][1][3] = 0
        self.assertFalse(coverage.guarded_result_store(lines, SSA))
        lines = function()
        del lines[2]["call_sites"]
        self.assertFalse(coverage.guarded_result_store(lines, SSA))


if __name__ == "__main__":
    unittest.main()
