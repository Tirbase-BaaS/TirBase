CC ?= cc
CARGO ?= cargo
ROOT := ../..

LIB := $(ROOT)/target/release/libtirbase_ffi.a

.PHONY: all build run clean
all: build

build: $(LIB)
	$(CC) -I$(ROOT)/tirbase-ffi main.c $(LIB) -o c-device -lpthread -ldl -lm

$(LIB):
	cd $(ROOT) && $(CARGO) build -p tirbase-ffi --release

run: build
	./c-device

clean:
	rm -f c-device
