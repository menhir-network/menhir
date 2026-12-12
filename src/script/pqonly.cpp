// Copyright (c) 2026-present The Menhir developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/pqonly.h>

#include <script/script.h>

bool IsPqOnlyOutput(const CScript& script)
{
    return script.IsPayToMerkleRoot() || (!script.empty() && script[0] == OP_RETURN);
}
