PYTHON ?= python3
ifeq ($(shell uname -s),Darwin)
BREW_PREFIX ?= $(shell brew --prefix)
SODIUM ?= $(BREW_PREFIX)/opt/libsodium
endif
ifdef SODIUM
CPPFLAGS += -I$(SODIUM)/include
LDFLAGS += -L$(SODIUM)/lib
endif
LDLIBS += -lsodium
ifneq (,$(filter Windows_NT UCRT64,$(OS) $(MSYSTEM)))
LDLIBS += -lcrypt32
else
PIC := -fPIC
endif
HAJIMU ?= ../../../jp/nihongo
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++17
TARGET := hajimu_crypto.hjp
.PHONY: all test
all: $(TARGET)
$(TARGET): plugin.cpp $(wildcard *.hpp *.h) Makefile
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -I. $(PIC) -shared plugin.cpp $(LDFLAGS) $(LDLIBS) -o $@
test: all
	$(PYTHON) tests/regression.py "$(HAJIMU)"
	$(PYTHON) tests/rotation.py "$(HAJIMU)"
