bgf() { ( sleep 0.3; /bin/date; /usr/bin/id ) & }
bgf >/dev/null 2>&1
alias ll='ls -l'
sleep 0.8
export B=2
