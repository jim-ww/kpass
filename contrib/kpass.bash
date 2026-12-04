# bash completion for kpass. Source it, or put it in your bash-completion
# directory as "kpass".
#
# Entry names come from the running agent: with nothing unlocked, only
# commands are completed, and nothing ever asks for a passphrase.

_kpass_list() {
	local line
	while IFS= read -r line; do
		[[ $line == "$2"* ]] && COMPREPLY+=("$(printf '%q' "$line")")
	done < <(kpass ls "$1" </dev/null 2>/dev/null)
}

_kpass() {
	local cur=${COMP_WORDS[COMP_CWORD]}
	local commands="ls show find add edit generate rm mv cp attach history trash init db agent lock browser export import merge help"
	COMPREPLY=()
	[[ $cur == -* ]] && return

	if ((COMP_CWORD == 1)); then
		COMPREPLY=($(compgen -W "$commands" -- "$cur"))
		_kpass_list -f "$cur"
		return
	fi
	case ${COMP_WORDS[1]} in
	ls) _kpass_list -d "$cur" ;;
	mv) _kpass_list -f "$cur"; _kpass_list -d "$cur" ;;
	init | import | merge) COMPREPLY=($(compgen -f -- "$cur")) ;;
	attach) if ((COMP_CWORD == 2)); then _kpass_list -f "$cur"; else COMPREPLY=($(compgen -f -- "$cur")); fi ;;
	agent) COMPREPLY=($(compgen -W "status stop" -- "$cur")) ;;
	browser) COMPREPLY=($(compgen -W "install uninstall status" -- "$cur")) ;;
	db | lock | help | export | trash | find) ;;
	*) _kpass_list -f "$cur" ;;
	esac
}

complete -F _kpass kpass
