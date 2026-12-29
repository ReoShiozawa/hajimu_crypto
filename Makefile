BREW_PREFIX ?= $(shell brew --prefix)
SODIUM ?= $(BREW_PREFIX)/opt/libsodium
CPPFLAGS += -I$(SODIUM)/include
LDLIBS += -L$(SODIUM)/lib -lsodium
HAJIMU ?= ../../../jp/nihongo
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17
TARGET := hajimu_crypto.hjp
.PHONY: all test
all: $(TARGET)
$(TARGET): plugin.cpp $(wildcard *.hpp *.h) Makefile
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -I. -fPIC -shared plugin.cpp $(LDLIBS) -o $@
test: all
	python3 tests/regression.py "$(HAJIMU)"
