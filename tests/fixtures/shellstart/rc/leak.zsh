f() { local T=fixture-secret-value; : $T; /usr/bin/true; }
f 2>>"${${(%):-%x}:A:h}/leak.txt"
v=$(f 2>&1)
