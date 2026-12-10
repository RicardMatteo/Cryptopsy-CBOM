"""Fixed DNS record texts, in the normalised form produced by DnsPythonResolver."""
KEY_B64 = "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="
KSK = f"257 3 13 {KEY_B64}"  # key tag 2371
ZSK = f"256 3 13 {KEY_B64}"  # key tag 2370
DIGEST = "1f987cc6583e92df0890718c42b4e15ae2f02ac9ccb3b2e0f7c0b8b7f1c5d1f2"
DS = f"2371 13 2 {DIGEST}"
TLSA_HASH = "0c72ac70b745ac19998811b131d662c9ac69dbdbe7cb23e5b514b56664c5d3d6"
SOA = "ns1.example.com. hostmaster.example.com. 2026121001 7200 3600 1209600 3600"
