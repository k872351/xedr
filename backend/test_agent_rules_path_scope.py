"""Regression: path_prefixes recursive / root-only / children-only."""

from backend.agent_rules import (
    _normalize_path_prefix,
    _path_children_only_match,
    _path_prefix_allowed,
    _path_root_only_match,
    _path_scope_allowed,
)


def test_path_root_only_match():
    base = "c:\\users\\public\\"
    assert _path_root_only_match(r"c:\users\public\drop.exe", base)
    assert not _path_root_only_match(r"c:\users\public\sub\drop.exe", base)
    assert not _path_root_only_match(r"c:\users\public\\", base)


def test_path_children_only_match():
    base = "c:\\users\\public\\"
    assert _path_children_only_match(r"c:\users\public\sub\drop.exe", base)
    assert _path_children_only_match(r"c:\users\public\a\b\c.exe", base)
    assert not _path_children_only_match(r"c:\users\public\drop.exe", base)
    assert not _path_children_only_match(r"c:\users\public\\", base)


def test_normalize_children_star():
    assert _normalize_path_prefix(r"C:\Users\Public\*") == r"C:\Users\Public\*"
    assert _normalize_path_prefix("C:\\Users\\Public\\*\\") == r"C:\Users\Public\*"


def test_path_scope_recursive_root_only_children_only():
    nested = {"path": r"C:\Users\Public\sub\a.exe"}
    root = {"path": r"C:\Users\Public\a.exe"}

    # In Python source strings:
    #   "C:\\Users\\Public\\"   → ends with one backslash  (recursive)
    #   "C:\\Users\\Public\\\\" → ends with two backslashes (root-only)
    #   "C:\\Users\\Public\\*"  → children-only
    recursive = "C:\\Users\\Public\\"
    root_only = "C:\\Users\\Public\\\\"
    children = "C:\\Users\\Public\\*"

    assert recursive.endswith("\\") and not recursive.endswith("\\\\")
    assert root_only.endswith("\\\\")

    assert _path_scope_allowed(nested, [recursive]) is True
    assert _path_scope_allowed(root, [recursive]) is True
    assert _path_scope_allowed(nested, [root_only]) is False
    assert _path_scope_allowed(root, [root_only]) is True
    assert _path_prefix_allowed(root, [root_only]) is True
    assert _path_scope_allowed(nested, []) is True

    assert _path_scope_allowed(nested, [children]) is True
    assert _path_scope_allowed(root, [children]) is False
    # 根 + 子 两条互不重叠
    assert _path_scope_allowed(root, [root_only]) and not _path_scope_allowed(root, [children])
    assert _path_scope_allowed(nested, [children]) and not _path_scope_allowed(nested, [root_only])
