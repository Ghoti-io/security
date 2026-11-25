/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Security.
 *
 * Ghoti.io Security is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Security is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * The AES S-box and its inverse on bit planes: q[i] holds bit i of 64
 * bytes. Written by tools/gen-aes-sbox.py, which derives both from FIPS
 * 197 and checks them on every byte. Do not edit.
 */

#ifndef GHOTI_IO_GSEC_AES_SBOX_H
#define GHOTI_IO_GSEC_AES_SBOX_H

#include <ghoti.io/security/macros.h>

#include <stdint.h>

/* SubBytes. 36 ANDs and 105 XORs. */
static inline void aes_sbox(uint64_t q[8]) {
  const uint64_t t1 = q[1] ^ q[6];
  const uint64_t t2 = q[4] ^ q[7];
  const uint64_t t3 = q[3] ^ t1;
  const uint64_t t4 = q[0] ^ q[2];
  const uint64_t t5 = q[4] ^ q[5];
  const uint64_t t6 = q[5] ^ q[7];
  const uint64_t t7 = q[6] ^ t2;
  const uint64_t t8 = q[1] ^ t4;
  const uint64_t t9 = q[2] ^ t3;
  const uint64_t t10 = q[0] ^ q[5];
  const uint64_t t11 = q[2] ^ q[3];
  const uint64_t t12 = q[5] ^ t7;
  const uint64_t t13 = q[7] ^ t1;
  const uint64_t t14 = q[0] ^ t5;
  const uint64_t t15 = q[1] ^ t6;
  const uint64_t t16 = q[1] ^ t11;
  const uint64_t t17 = q[2] ^ q[5];
  const uint64_t t18 = q[3] ^ q[6];
  const uint64_t t19 = q[3] ^ t4;
  const uint64_t t20 = q[3] ^ t10;
  const uint64_t t21 = q[4] ^ t3;
  const uint64_t t22 = q[4] ^ t8;
  const uint64_t t23 = q[5] ^ t2;
  const uint64_t t24 = q[5] ^ t3;
  const uint64_t t25 = q[5] ^ t8;
  const uint64_t t26 = q[7] ^ t3;
  const uint64_t t27 = q[7] ^ t18;
  const uint64_t t28 = t1 ^ t2;
  const uint64_t t29 = t1 ^ t5;
  const uint64_t t30 = t2 ^ t3;
  const uint64_t t31 = t2 ^ t9;
  const uint64_t t32 = t4 ^ t13;
  const uint64_t t33 = t5 ^ t9;
  const uint64_t t34 = t6 ^ t8;
  const uint64_t t35 = t6 ^ t9;
  const uint64_t t36 = t7 ^ t11;
  const uint64_t t37 = t12 ^ t19;
  const uint64_t t38 = t36 & t10;
  const uint64_t t39 = t28 & q[3];
  const uint64_t t40 = t16 & t20;
  const uint64_t t41 = t33 & t17;
  const uint64_t t42 = t6 & t26;
  const uint64_t t43 = t31 & t35;
  const uint64_t t44 = t15 & t4;
  const uint64_t t45 = t29 & t13;
  const uint64_t t46 = t7 & t32;
  const uint64_t t47 = t38 ^ t39;
  const uint64_t t48 = t38 ^ t40;
  const uint64_t t49 = t41 ^ t43;
  const uint64_t t50 = t42 ^ t43;
  const uint64_t t51 = t44 ^ t45;
  const uint64_t t52 = t44 ^ t46;
  const uint64_t t53 = t14 ^ t47;
  const uint64_t t54 = t12 ^ t48;
  const uint64_t t55 = t1 ^ t47;
  const uint64_t t56 = t27 ^ t48;
  const uint64_t t57 = t49 ^ t53;
  const uint64_t t58 = t50 ^ t54;
  const uint64_t t59 = t51 ^ t55;
  const uint64_t t60 = t52 ^ t56;
  const uint64_t t61 = t59 ^ t60;
  const uint64_t t62 = t57 ^ t58;
  const uint64_t t63 = t59 & t57;
  const uint64_t t64 = t60 & t58;
  const uint64_t t65 = t61 & t62;
  const uint64_t t66 = t63 ^ t58;
  const uint64_t t67 = t64 ^ t57;
  const uint64_t t68 = t65 ^ t59;
  const uint64_t t69 = t60 ^ t66;
  const uint64_t t70 = t66 ^ t68;
  const uint64_t t71 = t67 ^ t69;
  const uint64_t t72 = t71 ^ t70;
  const uint64_t t73 = t57 ^ t59;
  const uint64_t t74 = t58 ^ t60;
  const uint64_t t75 = t73 ^ t74;
  const uint64_t t76 = t72 ^ t70;
  const uint64_t t77 = t73 & t72;
  const uint64_t t78 = t74 & t70;
  const uint64_t t79 = t75 & t76;
  const uint64_t t80 = t59 ^ t60;
  const uint64_t t81 = t72 ^ t70;
  const uint64_t t82 = t59 & t72;
  const uint64_t t83 = t60 & t70;
  const uint64_t t84 = t80 & t81;
  const uint64_t t85 = t77 ^ t78;
  const uint64_t t86 = t77 ^ t79;
  const uint64_t t87 = t82 ^ t83;
  const uint64_t t88 = t82 ^ t84;
  const uint64_t t89 = t85 ^ t86;
  const uint64_t t90 = t87 ^ t88;
  const uint64_t t91 = t85 ^ t87;
  const uint64_t t92 = t86 ^ t88;
  const uint64_t t93 = t89 ^ t90;
  const uint64_t t94 = t37 & t85;
  const uint64_t t95 = t30 & t86;
  const uint64_t t96 = t25 & t89;
  const uint64_t t97 = t21 & t87;
  const uint64_t t98 = t24 & t88;
  const uint64_t t99 = t5 & t90;
  const uint64_t t100 = t34 & t91;
  const uint64_t t101 = t23 & t92;
  const uint64_t t102 = t22 & t93;
  const uint64_t t103 = t36 & t85;
  const uint64_t t104 = t28 & t86;
  const uint64_t t105 = t16 & t89;
  const uint64_t t106 = t33 & t87;
  const uint64_t t107 = t6 & t88;
  const uint64_t t108 = t31 & t90;
  const uint64_t t109 = t15 & t91;
  const uint64_t t110 = t29 & t92;
  const uint64_t t111 = t7 & t93;
  const uint64_t t112 = t106 ^ t111;
  const uint64_t t113 = t94 ^ t95;
  const uint64_t t114 = t107 ^ t112;
  const uint64_t t115 = t97 ^ t99;
  const uint64_t t116 = t101 ^ t102;
  const uint64_t t117 = t110 ^ t114;
  const uint64_t t118 = t96 ^ t116;
  const uint64_t t119 = t97 ^ t98;
  const uint64_t t120 = t100 ^ t113;
  const uint64_t t121 = t103 ^ t104;
  const uint64_t t122 = t113 ^ t115;
  const uint64_t t123 = t117 ^ t118;
  const uint64_t t124 = t94 ^ t115;
  const uint64_t t125 = t95 ^ t123;
  const uint64_t t126 = t101 ^ t106;
  const uint64_t t127 = t102 ^ t119;
  const uint64_t t128 = t104 ^ t105;
  const uint64_t t129 = t108 ^ t109;
  const uint64_t t130 = t108 ^ t120;
  const uint64_t t131 = t109 ^ t114;
  const uint64_t t132 = t112 ^ t128;
  const uint64_t t133 = t116 ^ t119;
  const uint64_t t134 = t117 ^ t122;
  const uint64_t t135 = t120 ^ t127;
  const uint64_t t136 = t121 ^ t122;
  const uint64_t t137 = t121 ^ t126;
  const uint64_t t138 = t123 ^ t124;
  const uint64_t t139 = t129 ^ t132;
  const uint64_t t140 = t130 ^ t137;
  const uint64_t t141 = t131 ^ t136;

  q[0] = ~t134;
  q[1] = ~t135;
  q[2] = t133;
  q[3] = t141;
  q[4] = t138;
  q[5] = ~t125;
  q[6] = ~t139;
  q[7] = t140;
}

/* InvSubBytes. 36 ANDs and 107 XORs. */
static inline void aes_inv_sbox(uint64_t q[8]) {
  q[0] = ~q[0];
  q[1] = ~q[1];
  q[5] = ~q[5];
  q[6] = ~q[6];
  const uint64_t t1 = q[0] ^ q[2];
  const uint64_t t2 = q[1] ^ q[6];
  const uint64_t t3 = q[3] ^ t1;
  const uint64_t t4 = q[4] ^ q[5];
  const uint64_t t5 = q[7] ^ t2;
  const uint64_t t6 = q[0] ^ q[3];
  const uint64_t t7 = t1 ^ t4;
  const uint64_t t8 = q[1] ^ q[4];
  const uint64_t t9 = q[5] ^ t2;
  const uint64_t t10 = q[1] ^ q[5];
  const uint64_t t11 = q[2] ^ t5;
  const uint64_t t12 = q[6] ^ t4;
  const uint64_t t13 = q[7] ^ t3;
  const uint64_t t14 = q[7] ^ t6;
  const uint64_t t15 = q[7] ^ t7;
  const uint64_t t16 = t3 ^ t5;
  const uint64_t t17 = q[0] ^ t9;
  const uint64_t t18 = q[0] ^ t12;
  const uint64_t t19 = q[1] ^ t15;
  const uint64_t t20 = q[3] ^ q[7];
  const uint64_t t21 = q[3] ^ t4;
  const uint64_t t22 = q[3] ^ t5;
  const uint64_t t23 = q[4] ^ q[7];
  const uint64_t t24 = q[4] ^ t2;
  const uint64_t t25 = q[4] ^ t11;
  const uint64_t t26 = q[5] ^ t14;
  const uint64_t t27 = q[5] ^ t16;
  const uint64_t t28 = q[6] ^ t6;
  const uint64_t t29 = t1 ^ t23;
  const uint64_t t30 = t2 ^ t7;
  const uint64_t t31 = t3 ^ t8;
  const uint64_t t32 = t3 ^ t9;
  const uint64_t t33 = t3 ^ t10;
  const uint64_t t34 = t3 ^ t12;
  const uint64_t t35 = t3 ^ t24;
  const uint64_t t36 = t5 ^ t7;
  const uint64_t t37 = t8 ^ t13;
  const uint64_t t38 = t10 ^ t20;
  const uint64_t t39 = t36 & t9;
  const uint64_t t40 = t19 & t34;
  const uint64_t t41 = q[6] & t31;
  const uint64_t t42 = t16 & t27;
  const uint64_t t43 = t11 & t32;
  const uint64_t t44 = t6 & q[7];
  const uint64_t t45 = t21 & t13;
  const uint64_t t46 = t18 & t8;
  const uint64_t t47 = t28 & t37;
  const uint64_t t48 = t39 ^ t40;
  const uint64_t t49 = t39 ^ t41;
  const uint64_t t50 = t42 ^ t44;
  const uint64_t t51 = t43 ^ t44;
  const uint64_t t52 = t45 ^ t46;
  const uint64_t t53 = t45 ^ t47;
  const uint64_t t54 = q[0] ^ t48;
  const uint64_t t55 = t38 ^ t49;
  const uint64_t t56 = t30 ^ t48;
  const uint64_t t57 = t33 ^ t49;
  const uint64_t t58 = t50 ^ t54;
  const uint64_t t59 = t51 ^ t55;
  const uint64_t t60 = t52 ^ t56;
  const uint64_t t61 = t53 ^ t57;
  const uint64_t t62 = t60 ^ t61;
  const uint64_t t63 = t58 ^ t59;
  const uint64_t t64 = t60 & t58;
  const uint64_t t65 = t61 & t59;
  const uint64_t t66 = t62 & t63;
  const uint64_t t67 = t64 ^ t59;
  const uint64_t t68 = t65 ^ t58;
  const uint64_t t69 = t66 ^ t60;
  const uint64_t t70 = t61 ^ t67;
  const uint64_t t71 = t67 ^ t69;
  const uint64_t t72 = t68 ^ t70;
  const uint64_t t73 = t72 ^ t71;
  const uint64_t t74 = t58 ^ t60;
  const uint64_t t75 = t59 ^ t61;
  const uint64_t t76 = t74 ^ t75;
  const uint64_t t77 = t73 ^ t71;
  const uint64_t t78 = t74 & t73;
  const uint64_t t79 = t75 & t71;
  const uint64_t t80 = t76 & t77;
  const uint64_t t81 = t60 ^ t61;
  const uint64_t t82 = t73 ^ t71;
  const uint64_t t83 = t60 & t73;
  const uint64_t t84 = t61 & t71;
  const uint64_t t85 = t81 & t82;
  const uint64_t t86 = t78 ^ t79;
  const uint64_t t87 = t78 ^ t80;
  const uint64_t t88 = t83 ^ t84;
  const uint64_t t89 = t83 ^ t85;
  const uint64_t t90 = t86 ^ t87;
  const uint64_t t91 = t88 ^ t89;
  const uint64_t t92 = t86 ^ t88;
  const uint64_t t93 = t87 ^ t89;
  const uint64_t t94 = t90 ^ t91;
  const uint64_t t95 = t29 & t86;
  const uint64_t t96 = t22 & t87;
  const uint64_t t97 = t35 & t90;
  const uint64_t t98 = q[5] & t88;
  const uint64_t t99 = t26 & t89;
  const uint64_t t100 = t14 & t91;
  const uint64_t t101 = t15 & t92;
  const uint64_t t102 = t17 & t93;
  const uint64_t t103 = t25 & t94;
  const uint64_t t104 = t36 & t86;
  const uint64_t t105 = t19 & t87;
  const uint64_t t106 = q[6] & t90;
  const uint64_t t107 = t16 & t88;
  const uint64_t t108 = t11 & t89;
  const uint64_t t109 = t6 & t91;
  const uint64_t t110 = t21 & t92;
  const uint64_t t111 = t18 & t93;
  const uint64_t t112 = t28 & t94;
  const uint64_t t113 = t99 ^ t100;
  const uint64_t t114 = t96 ^ t102;
  const uint64_t t115 = t101 ^ t113;
  const uint64_t t116 = t104 ^ t106;
  const uint64_t t117 = t95 ^ t116;
  const uint64_t t118 = t103 ^ t108;
  const uint64_t t119 = t110 ^ t112;
  const uint64_t t120 = t97 ^ t114;
  const uint64_t t121 = t105 ^ t107;
  const uint64_t t122 = t114 ^ t117;
  const uint64_t t123 = t115 ^ t118;
  const uint64_t t124 = t115 ^ t120;
  const uint64_t t125 = t121 ^ t123;
  const uint64_t t126 = t96 ^ t98;
  const uint64_t t127 = t100 ^ t117;
  const uint64_t t128 = t101 ^ t119;
  const uint64_t t129 = t104 ^ t119;
  const uint64_t t130 = t106 ^ t125;
  const uint64_t t131 = t107 ^ t108;
  const uint64_t t132 = t108 ^ t109;
  const uint64_t t133 = t109 ^ t113;
  const uint64_t t134 = t111 ^ t112;
  const uint64_t t135 = t116 ^ t124;
  const uint64_t t136 = t118 ^ t122;
  const uint64_t t137 = t119 ^ t126;
  const uint64_t t138 = t122 ^ t128;
  const uint64_t t139 = t125 ^ t129;
  const uint64_t t140 = t127 ^ t137;
  const uint64_t t141 = t131 ^ t134;
  const uint64_t t142 = t132 ^ t135;
  const uint64_t t143 = t133 ^ t136;

  q[0] = t140;
  q[1] = t141;
  q[2] = t124;
  q[3] = t142;
  q[4] = t143;
  q[5] = t139;
  q[6] = t138;
  q[7] = t130;
}

#endif /* GHOTI_IO_GSEC_AES_SBOX_H */
