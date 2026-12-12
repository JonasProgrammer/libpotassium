# SPDX-FileCopyrightText: 2026 libpotassium team
# SPDX-License-Identifier: BSL-1.0

{
  description = "Development shell for libpotassium";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  outputs =
    { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      selectedStdenv = pkgs.gcc16Stdenv;

      mkDevShell = pkgs.mkShell.override {
        stdenv = selectedStdenv;
      };

      baseShell = mkDevShell {
        packages = with pkgs; [
          cmake
          ninja
          pkg-config
        ];

        buildInputs = [ pkgs.libsodium ];

        # Select nixpkgs' wrapped compilers.
        CC = "${selectedStdenv.cc}/bin/gcc";
        CXX = "${selectedStdenv.cc}/bin/g++";
      };

      fullShell = mkDevShell {
        inputsFrom = [ baseShell ];

        packages = [
          pkgs.doxygen
        ];

        buildInputs = [
          pkgs.catch2_3
          # ASan and UBSan runtimes from the selected GCC.
          selectedStdenv.cc.cc.lib
        ];
      };
    in
    {
      devShells.${system} = {
        default = baseShell;
        full = fullShell;
      };
    };
}
