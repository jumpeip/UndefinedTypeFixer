for t in "$@"; do python test/score.py $t | sed -n '/^==/p;/shown/p;/stack frame/p;/became/,$p'; done
