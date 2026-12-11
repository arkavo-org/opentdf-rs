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

/-! ## Lemmas -/

theorem toNat_ofNat_of_lt {n : Nat} (h : n < 0xd800) : (Char.ofNat n).toNat = n := by
  have hv : n.isValidChar := Or.inl h
  simp only [Char.ofNat, hv, dite_true, Char.ofNatAux, Char.toNat]
  simp

theorem asciiLowerChar_idem (c : Char) : asciiLowerChar (asciiLowerChar c) = asciiLowerChar c := by
  unfold asciiLowerChar
  by_cases h : 65 ≤ c.toNat ∧ c.toNat ≤ 90
  · have h' : (Char.ofNat (c.toNat + 32)).toNat = c.toNat + 32 := toNat_ofNat_of_lt (by omega)
    have hn : ¬ (65 ≤ c.toNat + 32 ∧ c.toNat + 32 ≤ 90) := by omega
    rw [ite_eq_left h, h', ite_eq_right_of_eq_false _ _ (eq_false hn)]
  · simp [h]

@[simp] theorem toList_asciiLower (s : String) :
    (asciiLower s).toList = s.toList.map asciiLowerChar := by
  simp [asciiLower]

theorem asciiLower_idem (s : String) : asciiLower (asciiLower s) = asciiLower s := by
  apply String.ext
  simp [List.map_map, Function.comp_def, asciiLowerChar_idem]

theorem asciiLower_eq_empty_iff {s : String} : asciiLower s = "" ↔ s = "" := by
  constructor
  · intro h
    have := congrArg String.toList h
    simp at this
    exact String.ext (by simpa using this)
  · rintro rfl; rfl

end Pdp
