# shellcheck shell=bash
# Keep this path separate from the in-depth host collector. Only API originals
# and the file server's configured shares and logs belong in this bundle.
preserve_originals() (
    local role=$1 case_id=$2 operator=$3 output_dir=$4
    local started started_epoch journal_start output_name source_rc=0 tar_rc=0
    local -a evidence=(acquisition.txt sources.nul sources.txt sources.stderr originals.tar.gz tar.stderr)

    case $role in api|fs) ;; *) return 1 ;; esac
    umask 077
    cd -- "$output_dir" || return 1
    case "$(findmnt -n -o FSTYPE -T .)" in
        fuse.vmhgfs-fuse|vmhgfs-fuse|vmhgfs|hgfs) ;;
        *) printf 'Evidence output is not on HGFS: %s\n' "$output_dir" >&2; return 1 ;;
    esac

    started_epoch=$(date +%s) || return 1
    started=$(date -u +%Y%m%dT%H%M%SZ) || return 1
    output_name=$(mktemp -d -- "${case_id}_${role}_${started}_originals_XXXXXXXX") || return 1
    printf 'result_dir=%s/%s\n' "$output_dir" "$output_name"
    cd -- "$output_name" || return 1
    printf 'result=RUNNING\n' > status.txt || return 1
    trap 'rc=$?; if (( rc != 0 && rc != 2 )); then printf "result=FAILED\n" > status.txt; fi' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP

    printf 'case_id=%s\nrole=%s\nhost=%s\noperator=%s\nstarted_utc=%s\n' \
        "$case_id" "$role" "$(hostname)" "$operator" "$started" > acquisition.txt || return 1

    sudo -- /bin/bash -s -- "$role" > sources.nul 2> sources.stderr <<'SOURCES' || source_rc=$?
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
shopt -s nullglob
cd / || exit 1
partial=0

is_local_path() {
    local source=$1
    [[ $(readlink -e -- "$source") == "$source" ]] || return 1
    case "$(findmnt -n -o FSTYPE -T "$source")" in
        ''|nfs*|cifs|smb*|fuse*|vmhgfs*|hgfs*|9p|virtiofs|autofs|ceph|afs|davfs*|glusterfs|lustre|gpfs) return 1 ;;
    esac
}

if [[ $1 == api ]]; then
    for source in /home/skyapi/skylogis-api/logs/api.log /var/log/auth.log /var/log/audit/audit.log; do
        if [[ ! -f $source ]] || ! is_local_path "$source"; then
            printf 'Required API log missing or unavailable: %s\n' "$source" >&2
            partial=2
        fi
        for copy in "$source" "$source".*; do
            if [[ -f $copy ]] && is_local_path "$copy"; then
                printf '%s\0' "${copy#/}" || exit 1
            fi
        done
    done
else
    for share in Finance Downloads; do
        path=$(testparm -s --section-name="$share" --parameter-name=path) || path=''
        path=${path%/}
        if [[ $path != /* || $path == / || ! -d $path ]] || ! is_local_path "$path"; then
            printf 'Configured Samba share unavailable: %s (%s)\n' "$share" "$path" >&2
            [[ $share == Downloads && -z $path ]] || partial=2
            continue
        fi
        case $path in
            /dev|/dev/*|/proc|/proc/*|/sys|/sys/*|/run|/run/*|/etc|/etc/*|/mnt/hgfs|/mnt/hgfs/*|/home|/srv|/var|/usr|/mnt|/opt|/root|/tmp)
                printf 'Unsupported Samba source path: %s (%s)\n' "$share" "$path" >&2
                partial=2
                ;;
            *) printf '%s\0' "${path#/}" || exit 1 ;;
        esac
    done
    for source in /var/log/samba /var/log/syslog /var/log/syslog.*; do
        if [[ -e $source ]] && is_local_path "$source"; then
            printf '%s\0' "${source#/}" || exit 1
        fi
    done
fi

exit "$partial"
SOURCES

    tr '\0' '\n' < sources.nul > sources.txt || return 1
    if (( source_rc != 0 && source_rc != 2 )); then
        cat -- sources.stderr >&2
        printf 'Original source discovery failed.\n' >&2
        return 1
    fi

    if [[ $role == fs ]]; then
        journal_start=$(( started_epoch - 7 * 86400 ))
        printf 'journal_since_epoch_utc=%s\njournal_until_epoch_utc=%s\n' \
            "$journal_start" "$started_epoch" >> acquisition.txt || return 1
        if ! sudo -- /usr/bin/testparm -s > samba-config.txt 2>> sources.stderr; then
            printf 'Samba configuration export failed.\n' >> sources.stderr || return 1
            source_rc=2
        fi
        if ! sudo -- /usr/bin/journalctl --utc --no-pager -o short-iso-precise \
            --since "@$journal_start" --until "@$started_epoch" > journal.txt 2>> sources.stderr; then
            printf 'System journal export failed.\n' >> sources.stderr || return 1
            source_rc=2
        fi
        evidence+=(samba-config.txt journal.txt)
    fi

    if [[ ! -s sources.nul ]]; then
        printf 'No approved source files or directories were found.\n' >> sources.stderr || return 1
        if [[ $role == api || ! -s journal.txt ]]; then
            cat -- sources.stderr >&2
            return 1
        fi
        source_rc=2
    fi
    if (( source_rc == 2 )); then cat -- sources.stderr >&2; fi

    sudo -- /usr/bin/tar -C / --one-file-system -czf - --null -T - \
        < sources.nul > originals.tar.gz 2> tar.stderr || tar_rc=$?
    printf 'source_exit=%s\ntar_exit=%s\n' "$source_rc" "$tar_rc" >> acquisition.txt || return 1
    if [[ -s tar.stderr ]]; then cat -- tar.stderr >&2; fi
    sha256sum -- "${evidence[@]}" > SHA256SUMS || return 1
    if (( tar_rc > 1 )) || ! tar -tzf originals.tar.gz > /dev/null || ! sha256sum --strict -c -- SHA256SUMS; then
        printf 'verify_exit=1\n'
        return 1
    fi
    printf 'verify_exit=0\n'
    if (( tar_rc == 1 || source_rc == 2 )) || [[ -s tar.stderr ]]; then
        printf 'result=PARTIAL\n' | tee status.txt || return 1
        return 2
    fi
    printf 'result=COMPLETE\n' | tee status.txt || return 1
)
