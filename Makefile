ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

VERSION := 3.0.1

# The SDK commit, only shown in the log: make SDK=dfcd88c
SDK     ?= unknown

ELF     := ploader.elf
SOURCES := src/main.cpp src/common.cpp src/config.cpp src/process.cpp \
           src/deps.cpp src/remote.cpp src/sandbox.cpp src/target.cpp \
           src/cusa.cpp src/ppsa.cpp src/service.cpp src/padhook.cpp \
           src/padhook_mem.cpp src/padhook_module.cpp src/padhook_stage.cpp \
           src/padhook_stub.cpp src/padhook_loader.cpp \
           src/util.cpp src/settings.cpp src/plugin.cpp src/stub.cpp \
           src/unlock.cpp src/menus.cpp src/watch.cpp src/trace.cpp \
           src/report.cpp src/web.cpp src/tile.cpp
CXXFLAGS += -std=c++17 -Wall -Wextra -O2 -g
CXXFLAGS += -DPLOADER_VERSION='"$(VERSION)"' -DPLOADER_SDK='"$(SDK)"'
LDFLAGS  +=

# Adds the tile and ends up inside $(ELF). The PS5's installer can freeze if the other
# libraries aren't loaded before it, so keep the order.
TILE      := tile.elf
TILE_LIBS := -Wl,--no-as-needed -lSceSystemService -lSceUserService -lSceIpmi -lSceAppInstUtil

all: $(ELF)

$(ELF): $(SOURCES) $(wildcard src/*.hpp web/*) $(TILE) Makefile
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LDFLAGS)
	$(STRIP) $@

$(TILE): tile/main.cpp tile/icon0.png Makefile
	$(CXX) $(CXXFLAGS) -o $@ tile/main.cpp $(TILE_LIBS)
	$(STRIP) $@

clean:
	rm -f $(ELF) $(TILE)
