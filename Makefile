CFLAGS ?= -O2

9lab-report.so: src/9lab-report.c include/terminal9-native-plugin.h include/terminal9-window-controls.h
	$(CC) $(CFLAGS) -Wall -Wextra -Werror -Iinclude -fPIC -shared -o $@ $< $(shell pkg-config --cflags --libs gtk+-3.0 gmodule-2.0)

.PHONY: install test clean
install: 9lab-report.so
	/usr/bin/python3 -I 9lab.py install

test:
	/usr/bin/python3 -m unittest discover -s tests
	@if test -f /usr/share/terminal9/terminal9-plugins.bash; then bash tests/plugin-install.sh; fi

clean:
	rm -f 9lab-report.so
	rm -rf tests/__pycache__ __pycache__
