{ system, stdenv, fetchzip, targetArch ? null }:

let
  # Allow explicit override of architecture, otherwise derive from host system
  # Both architectures use CLANGPDB; x64 uses the legacy C core
  archToolchain = if targetArch == "x86_64" then "X64-CLANGPDB-legacy"
         else if targetArch == "aarch64" then "AARCH64-CLANGPDB"
         else if system == "aarch64-linux" then "AARCH64-CLANGPDB"
         else "X64-CLANGPDB-legacy";
  hash = {
    "AARCH64-CLANGPDB" = "sha256-2RJdBTkF2kUEGANoaTWQHwRckNsEbZVURTN737XMhXc=";
    "X64-CLANGPDB-legacy" = "sha256-ebK5aweBETJav2OFzG/M9UrexGCRu7G4Z/u+SrfPN30=";
  }.${archToolchain};

in stdenv.mkDerivation rec {
  pname = "uefi-mu-msvm-${archToolchain}";
  version = "26.0.61";

  src = fetchzip {
    url =
      "https://github.com/microsoft/mu_msvm/releases/download/v${version}/firmware-RELEASE-${archToolchain}.tar.gz";
    stripRoot = false;
    inherit hash;
  };

  dontConfigure = true;
  dontBuild = true;

  installPhase = ''
    runHook preInstall
    mkdir $out
    cp FV/MSVM.fd $out
    runHook postInstall
  '';
}
