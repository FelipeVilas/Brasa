Name:           brasa
Version:        0.1.0
Release:        1%{?dist}
Summary:        Lightweight, privacy-focused Linux web browser

License:        MIT
URL:            https://github.com/FelipeVilas/Brasa
Source0:        %{url}/archive/refs/tags/v%{version}/%{name}-%{version}.tar.gz

BuildArch:      noarch

BuildRequires:  desktop-file-utils

Requires:       hicolor-icon-theme
Requires:       openssl-libs
Requires:       python3 >= 3.10
Requires:       python3-pyside6 >= 6.10
Requires:       qt6-qtwebengine

Recommends:     libsecret
Recommends:     python3-gobject
Recommends:     qt6-qttranslations
Recommends:     xdg-utils

%description
Brasa is a lightweight, privacy-focused Linux web browser built with PySide6
and Qt WebEngine. It features automatic tab suspension under configurable
memory caps, expiring temporary tabs, an Adblock Plus/uBlock filter engine,
an AES-256-GCM password manager, end-to-end encrypted sync, local language
detection with on-demand translation, Chrome/Chromium extensions, and Widevine
DRM support.

%prep
%autosetup -n Brasa-%{version}

%build
# Pure Python application; nothing to compile.

%install
install -Dpm 0644 -t %{buildroot}%{_datadir}/%{name} ./*.py
sed -i '1{/^#!/d}' %{buildroot}%{_datadir}/%{name}/app.py
install -Dpm 0755 brasa %{buildroot}%{_datadir}/%{name}/brasa
install -Dpm 0644 -t %{buildroot}%{_datadir}/%{name}/assets \
    assets/brasa.svg assets/caldera.png

install -dm 0755 %{buildroot}%{_bindir}
ln -s ../share/%{name}/brasa %{buildroot}%{_bindir}/%{name}

desktop-file-install \
    --dir=%{buildroot}%{_datadir}/applications \
    brasa.desktop

install -Dpm 0644 assets/brasa.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/%{name}.svg

%check
desktop-file-validate %{buildroot}%{_datadir}/applications/brasa.desktop

%files
%license LICENSE
%doc README.md
%{_bindir}/%{name}
%{_datadir}/%{name}/
%{_datadir}/applications/brasa.desktop
%{_datadir}/icons/hicolor/scalable/apps/%{name}.svg

%changelog
* Thu Dec 24 2026 FelipeVilas <167373812+FelipeVilas@users.noreply.github.com> - 0.1.0-1
- Initial RPM package for Brasa 0.1.0
