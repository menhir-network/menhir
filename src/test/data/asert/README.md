# ASERT external vectors

Origin: Bitcoin Cash Node, commit `1a79646efa3bca9bd9ad1cc93670900f5f5e573a`
("Integer ASERT difficulty algorithm with 2-day half-life and MTP activation (aserti3-2d)").
Generator: `contrib/testgen/gen_asert_test_vectors.cpp` at that commit, compiled against a stub
(`bchn_stub.h`) because the full node was not built. Validated against
`contrib/testgen/validate_nbits_aserti3_2d.py` (12/12 runs) and `contrib/menhir/asert.py` (14000 rows).

Pinned generator URL (the commit above; the review fetched it and got HTTP 200):
https://raw.githubusercontent.com/bitcoin-cash-node/bitcoin-cash-node/1a79646efa3bca9bd9ad1cc93670900f5f5e573a/contrib/testgen/gen_asert_test_vectors.cpp

Generation steps: compile that generator at the pinned commit against `bchn_stub.h` (the full node was not built), then
write the 12 runs. The stub and the exact command line were not kept in this repository, so the generation cannot be
re-run here. What can be checked here: the SHA-256 table below, `contrib/menhir/asert.py` (`check_vectors`, 14000 rows)
and the core (`CalculateASERT`, test `asert_external_vectors`).

Each `runNN.txt` starts with `##` header lines (description, anchor height, anchor parent time, anchor
nBits, start height, start time, iterations), then one row per block: `iteration height time target`, with
the target in hex. Total 14000 rows across the 12 files.

| File | SHA-256 |
|---|---|
| run01.txt | f6fb4291d192e10b310755fb95d587d8de94be3362dcee76ff073d17187409d3 |
| run02.txt | ea2033494e0271f9a24b2d29907121c0ed7fb1ef8b05c77c674dda7015d838e1 |
| run03.txt | 2e0f72529b91a97fd34750673f17a5527612d384e718e99496c455ea16a92bb2 |
| run04.txt | 4ecda8723cb9a4af50ee740cb2a2a247eee38f12771378bfa499854d8e883713 |
| run05.txt | b50d53bc7784f566d14dcec94a5e5b3780afd6980aa9e971eace95c201a25e7e |
| run06.txt | b4efb518654f6fd006954e0954a2ceeb60e7f95edde34512f703b1c74fe37570 |
| run07.txt | 3d68bc65f7b2c116a60362533df1326e7f77d4291609b6bb45888b3863f1382c |
| run08.txt | c62ac893fd59c34eb621021d1a3a873730eea14674ede71dc439681b25414c14 |
| run09.txt | 8ddc4573a88317efcadc7dd4aa862726d1e031b8c492385bf3a72fa829efce6f |
| run10.txt | a538a13ab67fc97e68d88cbfe4b13f21fadb506fdcbe88b3aba3d1d6be3f5f11 |
| run11.txt | bec4a8f108eda70eaba2c454f354375ba10f6bbdbce55ca6081228b54905aa5e |
| run12.txt | 4ed4bdbd4586e23aa7ab3e8019da5ca0fde38272597b230cba1f9acbd4fa2049 |

The independent Python reference matched all 14,000 vector targets.
