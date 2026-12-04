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
