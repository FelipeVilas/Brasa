spec ?= packaging/brasa.spec
outdir ?= .

.PHONY: srpm
srpm:
	dnf -y install rpmdevtools
	spectool -g -C . "$(spec)"
	rpmbuild -bs --define "_sourcedir ." --define "_srcrpmdir $(outdir)" "$(spec)"
