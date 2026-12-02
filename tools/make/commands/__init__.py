"""Command handlers: the thin layer between argparse and the domain modules.

Each module holds one help group's handlers. A handler reads its parsed
arguments, calls the domain, renders through output and returns the exit
code. Registration (names, arguments, help) is the CommandSpec table in
tools/make/cli.py.
"""
