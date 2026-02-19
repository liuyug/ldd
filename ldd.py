#!/usr/bin/env python3
# -*- encoding:utf-8 -*-
import os
import argparse

import pefile


def dll_search_paths(exe_file=None):
    """
    https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order
    """
    paths = []
    # 1. module dir
    paths.append(os.path.dirname(exe_file))
    # 2. application dir
    # paths.append(os.path.dirname(__file__))
    # 3. user dll search directory
    paths.extend([p.strip('.') for p in os.environ['PATH'].split(';') if p])
    # 4. %SystemRoot%\System32
    paths.append(os.path.join(os.environ['SystemRoot'], 'system32'))

    return paths


def dump(exe_file):
    pe = pefile.PE(exe_file)

    print(pe.dump_info())


def ldd(exe_file, verbose=False):
    dll_paths = dll_search_paths(exe_file)

    pe = pefile.PE(exe_file)

    # If the PE file was loaded using the fast_load=True argument, we will need to parse the data directories:
    pe.parse_data_directories()

    print("PE Imports")
    print("-" * 80)

    if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        return

    entries = pe.DIRECTORY_ENTRY_IMPORT
    # entries.sort(key=lambda x: str(x.dll[0]).lower())

    for entry in entries:
        dll_filename = entry.dll.decode()
        found = False
        for path in dll_paths:
            dll_path = os.path.join(path, dll_filename)
            if os.path.exists(dll_path):
                found = True
                break

        if found:
            print("  %s\t\t[ # imported functions: %02d]" % (
                dll_path,
                len(entry.imports)
            ))
        else:
            print("  %s\t\tNot Found [ # imported functions: %02d]" % (
                dll_filename,
                len(entry.imports)
            ))
        if verbose:
            for imp in entry.imports:
                print("    %s  %s" % (hex(imp.address), imp.name.decode()))


class App(object):
    name = 'ldd'
    description = 'List Dynamic Dependencies for Windows'
    version = '1.0'
    url = ''
    author_email = 'liuyug@gmail.com'
    license = ''

    def run(self):
        about = f'{self.name} v{self.version} {self.description}'
        parser = argparse.ArgumentParser(description=App.description)
        parser.add_argument('--version', action='version', version=about,
                            help='show version')
        parser.add_argument('-v', '--verbose', action='count',
                            default=0, help='verbose output')

        parser.add_argument('--ldd', action='store_true', help='ldd, default option')
        parser.add_argument('--dump', action='store_true', help='dump info')
        parser.add_argument('exefile', metavar='<exe_file>', help='ldd execuable file')

        args = parser.parse_args()

        if args.dump:
            dump(args.exefile)
        elif args.exefile:
            ldd(args.exefile, verbose=args.verbose > 0)
        else:
            parser.print_help()


if __name__ == '__main__':
    App().run()
