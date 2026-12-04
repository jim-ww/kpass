# fish completion for kpass. Put it in ~/.config/fish/completions/.
#
# Entry names come from the running agent: with nothing unlocked, only
# commands are completed, and nothing ever asks for a passphrase.

set -l commands ls show find add edit generate rm mv cp attach history trash init db agent lock browser export import merge help

function __kpass_list
    kpass ls $argv </dev/null 2>/dev/null
end

complete -c kpass -f
complete -c kpass -n "not __fish_seen_subcommand_from $commands" -a "$commands"
complete -c kpass -n "not __fish_seen_subcommand_from $commands" -a "(__kpass_list -f)"
complete -c kpass -n "__fish_seen_subcommand_from show edit generate rm cp history" -a "(__kpass_list -f)"
complete -c kpass -n "__fish_seen_subcommand_from mv" -a "(__kpass_list -f; __kpass_list -d)"
complete -c kpass -n "__fish_seen_subcommand_from ls" -a "(__kpass_list -d)"
complete -c kpass -n "__fish_seen_subcommand_from attach init import merge" -F
complete -c kpass -n "__fish_seen_subcommand_from agent" -a "status stop"
complete -c kpass -n "__fish_seen_subcommand_from browser" -a "install uninstall status"
