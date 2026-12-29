// ---------------------------------------------------------------------
// Vendored from: https://github.com/csnover/ida-misc/blob/master/generic/copy_struct_to_struct.idc
// License: CC0-1.0 (public domain dedication)
// No copyright line in repo LICENSE.md (CC0 1.0 Universal); script header: https://github.com/csnover/ida-misc
// Purpose: struct-to-struct field/comment copy (AskStr, GetStrucIdByName, substr, Warning).
// Compat (decompilation-craft --idc): see VENDOR.md in this directory.
// Compat status: FAIL verbatim (#include/auto-main core gaps); shimmed PASS (AskStr -> GetStrucIdByName -1 -> Warning early return). Member copy APIs (GetMember*/SetMember*) not implemented and unreached on this path.
// Original file follows verbatim below this header.
// ---------------------------------------------------------------------
// https://github.com/csnover/ida-misc
//
// Copy defined field names and comments from one struct to another.

#include <idc.idc>

static main() {
	auto from = GetStrucIdByName(AskStr("", "Copy from"));
	auto to = GetStrucIdByName(AskStr("", "Copy to"));

	if (from == -1 || to == -1) {
		Warning("Nothing to do\n");
		return;
	}

	auto i = GetFirstMember(from);
	auto size = GetStrucSize(to);
	while (i < size) {
		auto tname = GetMemberName(to, i);
		auto name = GetMemberName(from, i);
		auto comment = GetMemberComment(from, i, 0);
		auto rcomment = GetMemberComment(from, i, 1);
		auto s = GetMemberSize(from, i);
		auto ts = GetMemberSize(to, i);

		if (s <= 0 && name == "") {
			i++;
			continue;
		}

		if (substr(name, 0, 6) == "field_") {
			i = i + s;
			continue;
		}

		if (s <= 0 || ts <= 0 || tname == -1 || name == -1) {
			Warning("Failed on %d: %s\n", i, name);
			return;
		}

		SetMemberName(to, i, name);
		if (comment != "") {
			SetMemberComment(to, i, comment, 0);
		}
		if (rcomment != "") {
			SetMemberComment(to, i, rcomment, 1);
		}
		i = i + s;
	}
}
