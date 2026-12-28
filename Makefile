ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF     := ploader.elf
SOURCES := main.cpp
HEADERS := stub.hpp web.hpp tile.hpp addresses.hpp $(wildcard web/*)
TILE    := tile.elf
VERSION := 2.9.0

# The SDK commit, only shown in the log: make SDK=dfcd88c
SDK     ?= unknown

CXXFLAGS += -std=c++17 -Wall -Wextra -O2
CXXFLAGS += -DPLOADER_VERSION='"$(VERSION)"' -DPLOADER_SDK='"$(SDK)"'
LDFLAGS  +=

# The installer can freeze if the others aren't loaded before it, so keep the order.
TILE_LIBS := -Wl,--no-as-needed -lSceSystemService -lSceUserService -lSceIpmi -lSceAppInstUtil

all: $(ELF)

$(ELF): $(SOURCES) $(HEADERS) $(TILE) Makefile
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LDFLAGS)
	$(STRIP) $@

# Ends up inside $(ELF).
$(TILE): tile.cpp web/icon0.png Makefile
	$(CXX) $(CXXFLAGS) -o $@ tile.cpp $(TILE_LIBS)
	$(STRIP) $@

clean:
	rm -f $(ELF) $(TILE)
