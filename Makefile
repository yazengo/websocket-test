# Makefile for WebSocket Test Tool with mbedTLS

CC = gcc
CFLAGS = -Wall -Wextra -O2 -std=c11
LDFLAGS = -lmbedtls -lmbedx509 -lmbedcrypto -lpthread

TARGET = websocket_test
SOURCE = websocket_test.c

.PHONY: all clean install

all: $(TARGET)

$(TARGET): $(SOURCE)
	$(CC) $(CFLAGS) -o $(TARGET) $(SOURCE) $(LDFLAGS)

clean:
	rm -f $(TARGET)

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/

uninstall:
	rm -f /usr/local/bin/$(TARGET)

help:
	@echo "Available targets:"
	@echo "  all       - Build the websocket_test binary (default)"
	@echo "  clean     - Remove built binary"
	@echo "  install   - Install to /usr/local/bin (requires root)"
	@echo "  uninstall - Remove from /usr/local/bin (requires root)"
	@echo "  help      - Show this help message"



