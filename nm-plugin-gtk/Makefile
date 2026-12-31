PLUGIN  = libnm-vpn-plugin-ghost.so
SRC     = ghost-nm-plugin.c
DIALOG  = ghost-auth-dialog
DIALOG  = ghost-auth-dialog

PKG     = libnm gtk+-3.0
CFLAGS  = -shared -fPIC -Wall -Wextra -Wno-unused-parameter \
          $(shell pkg-config --cflags $(PKG))
LIBS    = $(shell pkg-config --libs   $(PKG))

# Install path: NetworkManager looks in the multiarch NM lib dir.
NM_LIBDIR := /usr/lib/$(shell gcc -dumpmachine)/NetworkManager

.PHONY: all clean install test

all: $(PLUGIN) $(DIALOG)

$(DIALOG): ghost-auth-dialog.c
	$(CC) -Wall -Wextra -Wno-unused-parameter $(shell pkg-config --cflags libnm gtk+-3.0 libsecret-1) \
	    -o $@ $< $(shell pkg-config --libs libnm gtk+-3.0 libsecret-1)

test: $(DIALOG)
	sh test.sh

$(PLUGIN): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LIBS)

install: $(PLUGIN) $(DIALOG)
	install -Dm755 $(DIALOG) /usr/local/libexec/$(DIALOG)
	install -Dm755 $(PLUGIN) $(NM_LIBDIR)/$(PLUGIN)
	@echo "Installed to $(NM_LIBDIR)/$(PLUGIN)"

clean:
	rm -f $(PLUGIN) $(DIALOG)
