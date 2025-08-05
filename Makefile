PREFIX ?= /usr/local
BINDIR = $(DESTDIR)$(PREFIX)/bin
LIBEXECDIR = $(DESTDIR)$(PREFIX)/libexec
MANDIR = $(DESTDIR)$(PREFIX)/share/man

# Enhanced CFLAGS with security hardening and optimization
CFLAGS += -Wall -Wextra -Werror -Wformat-security -Wstrict-prototypes \
          -Wmissing-prototypes -Wcast-align -Wpointer-arith -Wbad-function-cast \
          -Wmissing-declarations -Winline -Wundef -Wnested-externs \
          -Wshadow -Wwrite-strings -Wno-unused-parameter -Wfloat-equal \
          -Wstrict-aliasing=2 -O2 -g -DPREFIX=$(PREFIX)

# Security hardening flags
SECURITY_CFLAGS = -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
SECURITY_LDFLAGS = -Wl,-z,relro,-z,now

# Add security flags if supported by compiler
CFLAGS += $(SECURITY_CFLAGS)

# Static analysis support
ifdef STATIC_ANALYSIS
    CFLAGS += -fanalyzer
endif

all: autouseradd autouseradd-suid

autouseradd: autouseradd.c autouseradd_common.o
	$(CC) $(CFLAGS) $(SECURITY_LDFLAGS) -o $@ $^

autouseradd-suid: autouseradd-suid.c autouseradd_common.o
	$(CC) $(CFLAGS) $(SECURITY_LDFLAGS) -o $@ $^

autouseradd_common.o: autouseradd_common.c autouseradd_common.h
	$(CC) $(CFLAGS) -c -o $@ $<

install: autouseradd autouseradd-suid
	install -d $(BINDIR) $(LIBEXECDIR) $(MANDIR)/man1
	install -o root -g root -m u=rwx,g=rx,o=rx autouseradd $(BINDIR)/autouseradd
	install -o root -g root -m u=rwxs,g=rxs,o=rx autouseradd-suid $(LIBEXECDIR)/autouseradd-suid
	install -m u=rw,g=r,o=r autouseradd.1 $(MANDIR)/man1/autouseradd.1

check:
	docker build -f test-container.docker -t autouseradd .
	bats test.bats $(CHECKARGS)

# Static analysis target
analyze: autouseradd.c autouseradd-suid.c
	$(MAKE) STATIC_ANALYSIS=1 all

# Clean build artifacts
clean:
	rm -f autouseradd autouseradd-suid autouseradd_common.o

# Security audit using checksec if available
security-audit: autouseradd autouseradd-suid
	@if command -v checksec >/dev/null 2>&1; then \
		echo "Security audit for autouseradd:"; \
		checksec --file=autouseradd; \
		echo "Security audit for autouseradd-suid:"; \
		checksec --file=autouseradd-suid; \
	else \
		echo "checksec not found. Install it for security auditing."; \
	fi

.PHONY: all install check analyze clean security-audit
