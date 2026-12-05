{
  description = "A small pass-like CLI for KeePass databases";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs: {
        default = pkgs.buildGoModule {
          pname = "kpass";
          version = self.shortRev or self.dirtyShortRev or "dev";
          src = self;

          # Dependencies are vendored in the repository.
          vendorHash = null;

          env.CGO_ENABLED = 0;
          ldflags = [ "-s" "-w" ];

          nativeBuildInputs = [ pkgs.installShellFiles ];
          nativeCheckInputs = [ pkgs.keepassxc ];

          postInstall = ''
            installShellCompletion --cmd kpass \
              --bash contrib/kpass.bash \
              --zsh contrib/_kpass \
              --fish contrib/kpass.fish
          '';

          meta = {
            description = "A small pass-like CLI for KeePass databases";
            license = pkgs.lib.licenses.gpl3Only;
            mainProgram = "kpass";
          };
        };
      });

      homeManagerModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.services.kpass;

          # Where each browser looks for native messaging hosts, and whether it
          # names allowed extensions (Firefox and forks) or origins (Chromium).
          browsers = {
            firefox = {
              dir = ".mozilla/native-messaging-hosts";
              firefoxStyle = true;
            };
            librewolf = {
              dir = ".librewolf/native-messaging-hosts";
              firefoxStyle = true;
            };
            chrome.dir = ".config/google-chrome/NativeMessagingHosts";
            chromium.dir = ".config/chromium/NativeMessagingHosts";
            brave.dir = ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts";
            vivaldi.dir = ".config/vivaldi/NativeMessagingHosts";
            edge.dir = ".config/microsoft-edge/NativeMessagingHosts";
          };

          launcher = pkgs.writeShellScript "kpass-proxy" ''
            exec ${lib.getExe cfg.package} proxy "$@"
          '';

          manifest =
            name:
            builtins.toJSON (
              {
                name = "org.keepassxc.keepassxc_browser";
                description = "KeePassXC browser integration, served by kpass";
                path = "${launcher}";
                type = "stdio";
              }
              // (
                if browsers.${name}.firefoxStyle or false then
                  { allowed_extensions = [ "keepassxc-browser@keepassxc.org" ]; }
                else
                  {
                    allowed_origins = [
                      "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/"
                      "chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/"
                    ];
                  }
              )
            );
        in
        {
          options.services.kpass = {
            enable = lib.mkEnableOption "the kpass agent";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              description = "The kpass package.";
            };

            database = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "/home/alice/Documents/vault.kdbx";
              description = "The database, set as KPASS_DATABASE for the agent and the session.";
            };

            timeout = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "30m";
              description = "Idle time before the agent locks (KPASS_AGENT_TIMEOUT).";
            };

            notify = lib.mkEnableOption "a desktop notification each time the agent's keys are used";

            secretService = lib.mkEnableOption "the agent as the desktop's Secret Service (agent -s), in place of GNOME Keyring or KeePassXC; choose what it offers with kpass db -secret-service <group>";

            askpass = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              example = "\${pkgs.bemenu}/bin/bemenu -x indicator -p";
              description = "Prompt program for the agent (KPASS_ASKPASS): asks before a new browser connects, and unlocks for the browser.";
            };

            browsers = lib.mkOption {
              type = lib.types.listOf (lib.types.enum (builtins.attrNames browsers));
              default = [ ];
              example = [ "librewolf" ];
              description = "Browsers to set up for the KeePassXC extension; any turns on the agent's browser integration.";
            };
          };

          config = lib.mkIf cfg.enable {
            assertions = [
              {
                assertion = cfg.browsers == [ ] || cfg.database != null;
                message = "services.kpass.browsers needs services.kpass.database.";
              }
              {
                assertion = !cfg.secretService || cfg.database != null;
                message = "services.kpass.secretService needs services.kpass.database.";
              }
            ];

            home.packages = [ cfg.package ];
            home.sessionVariables = lib.optionalAttrs (cfg.database != null) {
              KPASS_DATABASE = cfg.database;
            };

            home.file = lib.listToAttrs (
              map (name: {
                name = "${browsers.${name}.dir}/org.keepassxc.keepassxc_browser.json";
                value.text = manifest name;
              }) cfg.browsers
            );

            # No NoNewPrivileges or similar hardening: quick unlock runs the
            # setuid unix_chkpwd.
            systemd.user.services.kpass-agent = {
              Unit.Description = "kpass agent";
              Service = {
                ExecStart =
                  "${lib.getExe cfg.package} agent"
                  + lib.optionalString (cfg.browsers != [ ]) " -b"
                  + lib.optionalString cfg.secretService " -s";
                Environment =
                  lib.optional (cfg.database != null) "KPASS_DATABASE=${cfg.database}"
                  ++ lib.optional (cfg.timeout != null) "KPASS_AGENT_TIMEOUT=${cfg.timeout}"
                  ++ lib.optional cfg.notify "KPASS_NOTIFY=1"
                  ++ lib.optional (cfg.askpass != null) "KPASS_ASKPASS=${cfg.askpass}";
                Restart = "on-failure";
              };
              Install.WantedBy = [ "default.target" ];
            };
          };
        };

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.go
            pkgs.keepassxc
          ];
        };
      });
    };
}
