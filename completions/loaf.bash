# bash completion for loaf

_loaf_installed()
{
	local f
	for f in /var/lib/pkgtools/packages/*; do
		f=${f##*/}
		printf '%s\n' "${f%-*-*-*}"
	done
}

# search wants a word, so nothing until theres one. REPO/word works too
_loaf_available()
{
	local repo= word=$1
	case $word in */*) repo=${word%%/*}/ word=${word#*/} ;; esac
	[ -n "$word" ] || return
	loaf search "$repo$word" 2>/dev/null |
		awk -v r="$repo" 'NF >= 3 && $2 !~ /^results?,$/ && index($1, w) == 1 { print r $1 }' w="$word"
}

_loaf_repos()
{
	loaf repos 2>/dev/null | awk 'NR > 1 { print $1 }'
}

_loaf()
{
	local cur=${COMP_WORDS[COMP_CWORD]} prev=${COMP_WORDS[COMP_CWORD-1]} cmd= i
	local cmds="update search info repos key install remove upgrade log undo check fix new-configs owns provides clean help"

	for ((i = 1; i < COMP_CWORD; i++)); do
		case ${COMP_WORDS[i]} in
		-c|--config) ((i++)) ;;
		-*) ;;
		*) cmd=${COMP_WORDS[i]}; break ;;
		esac
	done
	case $prev in
	-c|--config) COMPREPLY=($(compgen -f -- "$cur")); return ;;
	--root) COMPREPLY=($(compgen -d -- "$cur")); return ;;
	-j|--jobs) COMPREPLY=($(compgen -W "1 2 4 8 $(nproc 2>/dev/null)" -- "$cur")); return ;;
	esac
	if [ -z "$cmd" ]; then
		COMPREPLY=($(compgen -W "$cmds -c --config -h --help -V --version" -- "$cur"))
		return
	fi
	case $cmd in
	search) COMPREPLY=($(compgen -W "-d --desc -b --bin" -- "$cur")) ;;
	info) COMPREPLY=($(compgen -W "$(_loaf_available "$cur")" -- "$cur")) ;;
	key) COMPREPLY=($(compgen -W "-y --yes $(_loaf_repos)" -- "$cur")) ;;
	install)
		case $cur in
		-*) COMPREPLY=($(compgen -W "-y --yes -n --dry-run -j --jobs --root" -- "$cur")) ;;
		.*|/*|~*) COMPREPLY=($(compgen -f -- "$cur")) ;;
		*) COMPREPLY=($(compgen -W "$(_loaf_available "$cur")" -- "$cur")) ;;
		esac ;;
	remove)
		case $cur in
		-*) COMPREPLY=($(compgen -W "-n --dry-run -y --yes --root" -- "$cur")) ;;
		*) COMPREPLY=($(compgen -W "$(_loaf_installed)" -- "$cur")) ;;
		esac ;;
	upgrade)
		case $cur in
		-*) COMPREPLY=($(compgen -W "-y --yes -n --dry-run -j --jobs --reinstall --install-new --rebuild --root" -- "$cur")) ;;
		.*|/*|~*) COMPREPLY=($(compgen -f -- "$cur")) ;;
		*) COMPREPLY=($(compgen -W "$(_loaf_installed)" -- "$cur")) ;;
		esac ;;
	undo|log) COMPREPLY=($(compgen -W "-y --yes --root" -- "$cur")) ;;
	check) COMPREPLY=($(compgen -W "-v --deep --accept --root" -- "$cur")) ;;
	fix|clean) COMPREPLY=($(compgen -W "-y --yes -n --dry-run --root" -- "$cur")) ;;
	owns) COMPREPLY=($(compgen -f -- "$cur")) ;;
	esac
}

complete -F _loaf loaf
