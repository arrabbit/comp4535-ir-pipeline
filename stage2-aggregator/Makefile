CC      := cc
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2

CORE_SRCS := src/decoder.c src/parser_app.c src/parser_nginx.c \
             src/payload.c src/aggregator.c src/emitter.c
BIN       := log_aggregator

.PHONY: all test clean

all: $(BIN)

$(BIN): $(CORE_SRCS) src/main.c
	$(CC) $(CFLAGS) $(CORE_SRCS) src/main.c -o $(BIN)

test: test_decoder test_parser_app test_parser_nginx test_payload
	./test_decoder
	./test_parser_app
	./test_parser_nginx
	./test_payload

test_decoder: src/decoder.c executable-tests/test_decoder.c
	$(CC) $(CFLAGS) src/decoder.c executable-tests/test_decoder.c -o test_decoder

test_parser_app: src/decoder.c src/parser_app.c executable-tests/test_parser_app.c
	$(CC) $(CFLAGS) src/decoder.c src/parser_app.c executable-tests/test_parser_app.c -o test_parser_app

test_parser_nginx: src/decoder.c src/parser_nginx.c executable-tests/test_parser_nginx.c
	$(CC) $(CFLAGS) src/decoder.c src/parser_nginx.c executable-tests/test_parser_nginx.c -o test_parser_nginx

test_payload: src/decoder.c src/parser_app.c src/parser_nginx.c src/payload.c executable-tests/test_payload.c
	$(CC) $(CFLAGS) src/decoder.c src/parser_app.c src/parser_nginx.c src/payload.c executable-tests/test_payload.c -o test_payload

clean:
	rm -f $(BIN) test_decoder test_parser_app test_parser_nginx test_payload