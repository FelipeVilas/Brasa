#!/bin/sh
set -eu

dir=$(dirname -- "$(readlink -f -- "$0")")
data_home=${XDG_DATA_HOME:-$HOME/.local/share}
apps_dir=$data_home/applications
icons_dir=$data_home/icons/hicolor/scalable/apps
desktop_dst=$apps_dir/brasa.desktop
icon_dst=$icons_dir/brasa.svg

refresh_caches() {
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database -q "$apps_dir" 2>/dev/null || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q -t "$data_home/icons/hicolor" 2>/dev/null || true
    fi
}

case "${1:-}" in
    ""|--instalar)
        mkdir -p "$apps_dir" "$icons_dir"
        cp "$dir/assets/brasa.svg" "$icon_dst"
        case "$dir/brasa" in
            *[[:space:]\"\`\$\\]*)
                exec_cmd="\"$(printf '%s' "$dir/brasa" | sed 's/[\\"`$]/\\&/g')\""
                ;;
            *)
                exec_cmd=$dir/brasa
                ;;
        esac
        EXEC_CMD="$exec_cmd" awk '{
            if (index($0, "Exec=brasa ") == 1) {
                print "Exec=" ENVIRON["EXEC_CMD"] substr($0, 11)
            } else {
                print
            }
        }' "$dir/brasa.desktop" > "$desktop_dst"
        refresh_caches
        printf 'Instalado:\n  %s\n  %s\n' "$desktop_dst" "$icon_dst"
        ;;
    --desinstalar)
        rm -f "$desktop_dst" "$icon_dst"
        refresh_caches
        printf 'Removido:\n  %s\n  %s\n' "$desktop_dst" "$icon_dst"
        ;;
    *)
        printf 'Uso: %s [--instalar | --desinstalar]\n' "$0" >&2
        exit 2
        ;;
esac
