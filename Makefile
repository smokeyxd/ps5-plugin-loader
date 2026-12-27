ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF     := ploader.elf
SOURCES := main.cpp
HEADERS := stub.hpp web.hpp addresses.hpp $(wildcard web/*)
VERSION := 2.6.0

# The SDK commit, only shown in the log: make SDK=dfcd88c
SDK     ?= unknown

CXXFLAGS += -std=c++17 -Wall -Wextra -O2
CXXFLAGS += -DPLOADER_VERSION='"$(VERSION)"' -DPLOADER_SDK='"$(SDK)"'
LDFLAGS  +=

all: $(ELF)

$(ELF): $(SOURCES) $(HEADERS) Makefile
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LDFLAGS)
	$(STRIP) $@

clean:
	rm -f $(ELF)
