/*
    This file is part of TOS Blockchain Library.

    TOS Blockchain Library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published by
    the Free Software Foundation, either version 2 of the License, or
    (at your option) any later version.

    TOS Blockchain Library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with TOS Blockchain Library.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2025-2026 TOS Blockchain Teams
*/
#pragma once

#include "td/utils/Slice.h"
#include "tos/tos-types.h"

// Compiled only with TOS_INTERNAL_ANSWER_FAULT_INJECTION, for a test: which blocks this node applied
// with the very bytes that it had downloaded, and where it got them. A block that came in a broadcast,
// from a candidate or through the consensus is not among them, even if it was downloaded as well.
//
// Of use only if TOS_TEST_INTERNAL_ANSWERS names a file. Each such block becomes one line in
// <file>.applied. It changes nothing in the node.
namespace tos::validator {

// Downloads in this overlay are internal ones, or public ones.
void note_download_route_for_test(td::Bits256 overlay_id, bool internal);
// These bytes came from another node and are the block.
void note_downloaded_for_test(const BlockIdExt &id, td::Bits256 overlay_id, td::Slice data);
// The node does not have the block and is about to store these bytes as the block.
void note_storing_for_test(const BlockIdExt &id, td::Slice data);
void note_applied_for_test(const BlockIdExt &id);

}  // namespace tos::validator
