/-!
# ASCII lowercasing

Rust's `str::to_ascii_lowercase` maps the bytes `A`–`Z` to `a`–`z` and leaves every
other byte alone. In UTF-8 every byte of a non-ASCII character is ≥ 0x80, so this is
the same as mapping each `Char` in `A`–`Z` to its lowercase and leaving every other
character (including `İ` U+0130, `K` U+212A, `ß`, `ﬀ`) unchanged.

We define it explicitly rather than relying on `Char.toLower`/`String.toLower`.
-/

namespace Pdp

/-- ASCII lowercasing of one character: `A`–`Z` ↦ `a`–`z`, everything else unchanged. -/
def asciiLowerChar (c : Char) : Char :=
  if 65 ≤ c.toNat ∧ c.toNat ≤ 90 then Char.ofNat (c.toNat + 32) else c

/-- Rust `to_ascii_lowercase` on strings. -/
def asciiLower (s : String) : String :=
  String.ofList (s.toList.map asciiLowerChar)

end Pdp
