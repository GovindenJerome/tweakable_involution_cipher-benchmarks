.DEFAULT_GOAL := build
.PHONY: build check

build:
	meson setup --reconfigure build .
	meson compile -C build

check: build
	meson test -C build --print-errorlogs
	python3 -m unittest discover -s tests -p test_benchmark.py -v
