CXX      ?= g++
CXXFLAGS ?= -std=c++14 -O2 -Wall -Wextra -Wpedantic -Iinclude
LDFLAGS  ?=

CORE_SRCS := \
	src/hash.cpp \
	src/entropy.cpp \
	src/magic.cpp \
	src/pe_parser.cpp \
	src/strings_ioc.cpp \
	src/report.cpp

CORE_OBJS := $(CORE_SRCS:.cpp=.o)

ifeq ($(OS),Windows_NT)
	BIN_EXT := .exe
else
	BIN_EXT :=
endif

TARGET := sentinel-scope$(BIN_EXT)
TEST_BIN := sentinel_tests$(BIN_EXT)

.PHONY: all test clean

all: $(TARGET)

$(TARGET): $(CORE_OBJS) src/main.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

$(TEST_BIN): $(CORE_OBJS) tests/test_main.o
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

clean:
	rm -f $(CORE_OBJS) src/main.o tests/test_main.o $(TARGET) $(TEST_BIN)
