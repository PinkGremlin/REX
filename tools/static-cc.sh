#!/bin/sh
# Link Blood executables statically; compile-only invocations stay unchanged.
link=1
for arg in "$@"; do
    case "$arg" in
        -c|-S|-E|-fsyntax-only|-shared|-r|--version|-dumpmachine) link=0 ;;
    esac
done
if [ "$link" = 1 ]; then
    exec "${REX_CC:-clang}" "$@" -static
fi
exec "${REX_CC:-clang}" "$@"
