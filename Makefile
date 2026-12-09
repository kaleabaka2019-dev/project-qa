CC = clang
CFLAGS = -Oz -Wall -Wextra -fstack-protector-strong

all: build/qa

build/qa: src/qa.c
	mkdir -p build
	$(CC) $(CFLAGS) src/qa.c -o build/qa
	strip build/qa

clean:
	rm -rf build

.PHONY: all clean
