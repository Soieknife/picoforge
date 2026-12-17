# 本文件用于描述你的仓库内容。
# 它应返回一组 Nix 派生。
# 不应导入 <nixpkgs>；相反，应将 pkgs 作为参数传入。
# 不过让 pkgs 默认取自 <nixpkgs> 也是可以的，这样可以使用简短命令，例如：
#     nix-build -A mypackage

{ pkgs ? import <nixpkgs> { } }:

rec {
  picoforge = pkgs.callPackage ./package.nix { };
  default = picoforge;
}
