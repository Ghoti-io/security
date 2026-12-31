#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-3.0-only
#
# Copyright (C) 2026 Corey Pennycuff
#
# This file is part of Ghoti.io Security.
#
# Ghoti.io Security is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3 as
# published by the Free Software Foundation.
"""Write src/brainpool/bpNNN_params.h from RFC 5639's numbers.

`gen-brainpool.py` writes the three headers; `gen-brainpool.py --check` fails
when a header is not what it writes. Before writing anything it checks the
numbers against one another: p and q are prime, the twisted curve has a = -3
and is the image of the r1 curve under (x, y) -> (x Z^2, y Z^3), the
generator is on the curve and q times it is the identity.
"""

import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# RFC 5639 sections 3.4, 3.6 and 3.7, and the twisted curves beside them.
CURVES = {
    "brainpoolP256r1": {
        "p": ("A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D"
              "1F6E5377"),
        "A": ("7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44"
              "F330B5D9"),
        "B": ("26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18"
              "FF8C07B6"),
        "x": ("8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD"
              "9ACE3262"),
        "y": ("547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C7"
              "2F046997"),
        "q": ("A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82"
              "974856A7"),
    },
    "brainpoolP256t1": {
        "Z": ("3E2D4BD9597B58639AE7AA669CAB9837CF5CF20A2C852D10F655668D"
              "FC150EF0"),
        "A": ("A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D"
              "1F6E5374"),
        "B": ("662C61C430D84EA4FE66A7733D0B76B7BF93EBC4AF2F49256AE58101"
              "FEE92B04"),
        "x": ("A3E8EB3CC1CFE7B7732213B23A656149AFA142C47AAFBC2B79A19156"
              "2E1305F4"),
        "y": ("2D996C823439C56D7F7B22E14644417E69BCB6DE39D027001DABE8F3"
              "5B25C9BE"),
        "q": ("A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82"
              "974856A7"),
    },
    "brainpoolP384r1": {
        "p": ("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA19"
              "7FB71123ACD3A729901D1A71874700133107EC53"),
        "A": ("7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EF"
              "BA91F90F8AA5814A503AD4EB04A8C7DD22CE2826"),
        "B": ("04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA5"
              "3EEB62D57CB4390295DBC9943AB78696FA504C11"),
        "x": ("1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE"
              "0CBD10E8E826E03436D646AAEF87B2E247D4AF1E"),
        "y": ("8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054F"
              "F99129280E4646217791811142820341263C5315"),
        "q": ("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6C"
              "AC0425A7CF3AB6AF6B7FC3103B883202E9046565"),
    },
    "brainpoolP384t1": {
        "Z": ("41DFE8DD399331F7166A66076734A89CD0D2BCDB7D068E44E1F378F4"
              "1ECBAE97D2D63DBC87BCCDDCCC5DA39E8589291C"),
        "A": ("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA19"
              "7FB71123ACD3A729901D1A71874700133107EC50"),
        "B": ("7F519EADA7BDA81BD826DBA647910F8C4B9346ED8CCDC64E4B1ABD11"
              "756DCE1D2074AA263B88805CED70355A33B471EE"),
        "x": ("18DE98B02DB9A306F2AFCD7235F72A819B80AB12EBD653172476FECD"
              "462AABFFC4FF191B946A5F54D8D0AA2F418808CC"),
        "y": ("25AB056962D30651A114AFD2755AD336747F93475B7A1FCA3B88F2B6"
              "A208CCFE469408584DC2B2912675BF5B9E582928"),
        "q": ("8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6C"
              "AC0425A7CF3AB6AF6B7FC3103B883202E9046565"),
    },
    "brainpoolP512r1": {
        "p": ("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA"
              "703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C685"
              "28AA6056583A48F3"),
        "A": ("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CA"
              "EA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9"
              "E7C1AC4D77FC94CA"),
        "B": ("3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B5"
              "7F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD"
              "2809BD638016F723"),
        "x": ("81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EE"
              "F4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E68"
              "8B352209BCB9F822"),
        "y": ("7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B"
              "881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F05406"
              "78CD1E0F3AD80892"),
        "q": ("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA"
              "70330870553E5C414CA92619418661197FAC10471DB1D381085DDADD"
              "B58796829CA90069"),
    },
    "brainpoolP512t1": {
        "Z": ("12EE58E6764838B69782136F0F2D3BA06E27695716054092E60A80BE"
              "DB212B64E585D90BCE13761F85C3F1D2A64E3BE8FEA2220F01EBA5EE"
              "B0F35DBD29D922AB"),
        "A": ("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA"
              "703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C685"
              "28AA6056583A48F0"),
        "B": ("7CBBBCF9441CFAB76E1890E46884EAE321F70C0BCB4981527897504B"
              "EC3E36A62BCDFA2304976540F6450085F2DAE145C22553B465763689"
              "180EA2571867423E"),
        "x": ("640ECE5C12788717B9C1BA06CBC2A6FEBA85842458C56DDE9DB1758D"
              "39C0313D82BA51735CDB3EA499AA77A7D6943A64F7A3F25FE26F06B5"
              "1BAA2696FA9035DA"),
        "y": ("5B534BD595F5AF0FA2C892376C84ACE1BB4E3019B71634C01131159C"
              "AE03CEE9D9932184BEEF216BD71DF2DADF86A627306ECFF96DBB8BAC"
              "E198B61E00F8B332"),
        "q": ("AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA"
              "70330870553E5C414CA92619418661197FAC10471DB1D381085DDADD"
              "B58796829CA90069"),
    },
}

def prime(n):
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    rng = random.Random(1)
    for _ in range(48):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def add(p, a, one, two):
    if one is None:
        return two
    if two is None:
        return one
    if one[0] == two[0]:
        if (one[1] + two[1]) % p == 0:
            return None
        slope = (3 * one[0] * one[0] + a) * pow(2 * one[1], -1, p) % p
    else:
        slope = (two[1] - one[1]) * pow(two[0] - one[0], -1, p) % p
    x = (slope * slope - one[0] - two[0]) % p
    return x, (slope * (one[0] - x) - one[1]) % p


def multiply(p, a, k, point):
    out = None
    while k:
        if k & 1:
            out = add(p, a, out, point)
        point = add(p, a, point, point)
        k >>= 1
    return out


def limbs(value, n, indent):
    words = ["UINT64_C(0x%016x)" % ((value >> (64 * i)) & (2 ** 64 - 1))
             for i in range(n)]
    lines = [", ".join(words[i:i + 2]) for i in range(0, n, 2)]
    return (",\n" + indent).join(lines)


def header(bits):
    r1 = {k: int(v, 16) for k, v in CURVES["brainpoolP%dr1" % bits].items()}
    t1 = {k: int(v, 16) for k, v in CURVES["brainpoolP%dt1" % bits].items()}
    p, q, z = r1["p"], r1["q"], t1["Z"]
    n = bits // 64
    R = 1 << bits
    assert prime(p) and prime(q), "p or q is composite"
    assert p.bit_length() == bits and q.bit_length() == bits
    assert t1["q"] == q
    assert r1["A"] * z ** 4 % p == p - 3 and t1["A"] == p - 3
    assert r1["B"] * z ** 6 % p == t1["B"]
    g = (r1["x"], r1["y"])
    assert (g[1] ** 2 - g[0] ** 3 - r1["A"] * g[0] - r1["B"]) % p == 0
    assert multiply(p, r1["A"], q, g) is None
    gt = (g[0] * z ** 2 % p, g[1] * z ** 3 % p)
    assert (gt[1] ** 2 - gt[0] ** 3 + 3 * gt[0] - t1["B"]) % p == 0
    zinv = pow(z, -1, p)

    out = ["/* SPDX-License-Identifier: LGPL-3.0-only */",
           "/* Generated by tools/gen-brainpool.py from RFC 5639. Do not edit. */",
           "",
           "#ifndef GHOTI_IO_GSEC_BRAINPOOL_BP%d_PARAMS_H" % bits,
           "#define GHOTI_IO_GSEC_BRAINPOOL_BP%d_PARAMS_H" % bits,
           "",
           "#include <ghoti.io/security/macros.h>",
           "",
           "#include \"../ec/mont.h\"",
           ""]
    for name, m in (("BP_P", p), ("BP_Q", q)):
        out += ["static const gsec_mont %s = {" % name,
                "  {%s}," % limbs(m, n, "   "),
                "  UINT64_C(0x%x)," % (-pow(m, -1, 2 ** 64) % 2 ** 64),
                "  {%s}," % limbs(R * R % m, n, "   "),
                "  {%s}" % limbs(R % m, n, "   "),
                "};", ""]
    out += ["/* floor(q / 2). */",
            "static const uint64_t BP_HALF[%d] = {" % n,
            "    %s};" % limbs(q // 2, n, "    "), ""]
    values = (
        ("BP_B", "b of the twisted curve", t1["B"]),
        ("BP_Z2", "Z^2", z ** 2 % p),
        ("BP_Z3", "Z^3", z ** 3 % p),
        ("BP_ZI2", "Z^-2", zinv ** 2 % p),
        ("BP_ZI3", "Z^-3", zinv ** 3 % p),
        ("BP_GX", "the generator's x on the twisted curve", gt[0]),
        ("BP_GY", "and its y", gt[1]),
        ("BP_ONE", "one", 1),
    )
    for name, what, value in values:
        out += ["/* %s, in Montgomery form. */" % what,
                "#define %s_LIMBS \\" % name,
                "  {%s}" % limbs(value * R % p, n, "   ").replace(
                    ",\n", ", \\\n"), ""]
    out += ["#endif"]
    text = "\n".join(out) + "\n"
    return text


def main():
    check = sys.argv[1:] == ["--check"]
    for bits in (256, 384, 512):
        path = ROOT / "src" / "brainpool" / ("bp%d_params.h" % bits)
        text = header(bits)
        if check:
            if not path.is_file() or path.read_text(encoding="utf-8") != text:
                print("check-brainpool: %s is not what gen-brainpool.py writes"
                      % path.relative_to(ROOT), file=sys.stderr)
                return 1
        else:
            path.write_text(text, encoding="utf-8")
    if check:
        print("check-brainpool: the parameters agree with RFC 5639's numbers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
