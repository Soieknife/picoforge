/*
  运行方式：

      nix-shell maintainers/scripts/update.nix

  参见 https://nixos.org/manual/nixpkgs/unstable/#var-passthru-updateScript
*/
{
  package ? null,
  maintainer ? null,
  predicate ? null,
  get-script ? pkg: pkg.updateScript or null,
  path ? null,
  max-workers ? null,
  include-overlays ? false,
  keep-going ? null,
  commit ? null,
  skip-prompt ? null,
  order ? null,
}:

let
  pkgs = import <nixpkgs> (
    (
      if include-overlays == false then
        { overlays = [ ]; }
      else if include-overlays == true then
        { } # 让 Nixpkgs 以非纯方式包含 overlays。
      else
        { overlays = include-overlays; }
    )
    // {
      config.allowAliases = false;
    }
  );

  nur-pkgs = import ../../default.nix { };

  inherit (pkgs) lib;

  # 根据提取出的值移除列表中的重复元素。复杂度为 O(n^2)。
  nubOn =
    f: list:
    if list == [ ] then
      [ ]
    else
      let
        x = lib.head list;
        xs = lib.filter (p: f x != f p) (lib.drop 1 list);
      in
      [ x ] ++ nubOn f xs;

  /*
    递归查找 `pkgs` 中所有满足 `cond` 谓词的软件包（派生）。

    类型：packagesWithPath :: AttrPath → (AttrPath → derivation → bool) → AttrSet → List<AttrSet{attrPath :: str; package :: derivation; }>
          AttrPath :: [str]

    返回的软件包是一个命名对列表，包含：
      - attrPath：字符串化的属性路径（基于 `rootPath`）
      - package：对应的派生
  */
  packagesWithPath =
    rootPath: cond: pkgs:
    let
      packagesWithPathInner =
        path: pathContent:
        let
          result = builtins.tryEval pathContent;

          somewhatUniqueRepresentant =
            { package, attrPath }:
            {
              updateScript = (get-script package);
              # 某些更新器对所有软件包使用相同的 `updateScript` 值。
              # 同时比较 `meta.description`。
              position = package.meta.position or null;
              # 不能总是使用 `meta.position`，因为它可能不可用，
              # 也可能被多个软件包共用。
            };

          dedupResults = lst: nubOn somewhatUniqueRepresentant (lib.concatLists lst);
        in
        if result.success then
          let
            evaluatedPathContent = result.value;
          in
          if lib.isDerivation evaluatedPathContent then
            lib.optional (cond path evaluatedPathContent) {
              attrPath = lib.concatStringsSep "." path;
              package = evaluatedPathContent;
            }
          else if lib.isAttrs evaluatedPathContent then
            # 如果用户显式指向某个 attrSet，或其被标记为需要递归，则继续递归。
            if
              path == rootPath
              || evaluatedPathContent.recurseForDerivations or false
              || evaluatedPathContent.recurseForRelease or false
            then
              dedupResults (
                lib.mapAttrsToList (name: elem: packagesWithPathInner (path ++ [ name ]) elem) evaluatedPathContent
              )
            else
              [ ]
          else
            [ ]
        else
          [ ];
    in
    packagesWithPathInner rootPath pkgs;

  # 递归查找 `pkgs` 中所有满足 `cond` 谓词的软件包（派生）。
  packagesWith = packagesWithPath [ ];

  # 递归查找 `pkgs` 中所有 updateScript 满足指定谓词的软件包。
  packagesWithUpdateScriptMatchingPredicate =
    cond: packagesWith (path: pkg: (get-script pkg != null) && cond path pkg);

  # 递归查找 `pkgs` 中所有由指定维护者提供 updateScript 的软件包。
  packagesWithUpdateScriptAndMaintainer =
    maintainer':
    let
      maintainer =
        if !builtins.hasAttr maintainer' lib.maintainers then
          builtins.throw "名为 \`${maintainer'}\` 的维护者不存在于 \`maintainers/maintainer-list.nix\` 中。"
        else
          builtins.getAttr maintainer' lib.maintainers;
    in
    packagesWithUpdateScriptMatchingPredicate (
      path: pkg:
      (
        if builtins.hasAttr "maintainers" pkg.meta then
          (
            if builtins.isList pkg.meta.maintainers then
              builtins.elem maintainer pkg.meta.maintainers
            else
              maintainer == pkg.meta.maintainers
          )
        else
          false
      )
    );

  # 递归查找 `pkgs` 中 `path` 下所有带 updateScript 的软件包。
  packagesWithUpdateScript =
    path: pkgs:
    let
      prefix = lib.splitString "." path;
      pathContent = lib.attrByPath prefix null pkgs;
    in
    if pathContent == null then
      builtins.throw "属性路径 \`${path}\` 不存在。"
    else
      packagesWithPath prefix (path: pkg: (get-script pkg != null)) pathContent;

  # 在 `pkgs` 中查找 `path` 下的软件包，并要求其具有 updateScript。
  packageByName =
    path: pkgs:
    let
      package = lib.attrByPath (lib.splitString "." path) null pkgs;
    in
    if package == null then
      builtins.throw "属性名为 \`${path}\` 的软件包不存在。"
    else if get-script package == null then
      builtins.throw "属性名为 \`${path}\` 的软件包未定义 \`passthru.updateScript\` 属性。"
    else
      {
        attrPath = path;
        inherit package;
      };

  # 根据命令行参数匹配出的软件包列表。
  packages =
    if package != null then
      [ (packageByName package nur-pkgs) ]
    else if predicate != null then
      packagesWithUpdateScriptMatchingPredicate predicate nur-pkgs
    else if maintainer != null then
      packagesWithUpdateScriptAndMaintainer maintainer nur-pkgs
    else if path != null then
      packagesWithUpdateScript path nur-pkgs
    else
      builtins.throw "未提供参数。\n\n${helpText}";

  helpText = ''
    请运行：

        % nix-shell maintainers/scripts/update.nix --argstr maintainer garbas

    以对所有将 \`garbas\` 列为维护者且定义了 \`updateScript\` 的软件包运行更新脚本；或者：

        % nix-shell maintainers/scripts/update.nix --argstr package nautilus

    以对指定软件包运行更新脚本；或者

        % nix-shell maintainers/scripts/update.nix --arg predicate '(path: pkg: pkg.updateScript.name or null == "gnome-update-script")'

    以对所有匹配指定谓词的软件包运行更新脚本；或者

        % nix-shell maintainers/scripts/update.nix --argstr path gnome

    以对某个属性路径下的所有软件包运行更新脚本。

    你还可以添加

        --argstr max-workers 8

    以增加并行任务数，或者添加

        --argstr keep-going true

    以在单个更新失败时继续执行。

    对于支持自动提交的 updateScripts，你还可以通过添加

        --argstr commit true

    让更新器代你自动提交；通过

        --argstr skip-prompt true

    跳过提示。

    默认情况下，更新器会以任意顺序更新软件包。另外，你也可以根据软件包之间的依赖关系强制指定顺序：

        - 逆拓扑顺序（例如 {"gnome-text-editor", "gimp"}、{"gtk3", "gtk4"}、{"glib"}）适用于希望逐个检出提交、分别构建每个软件包，而某些待更新软件包会导致其他软件包大规模重建的情况。当然，这要求所有被更新的依赖者都不需要依赖的新版本。

            --argstr order reverse-topological

        - 拓扑顺序（例如 {"glib"}、{"gtk3", "gtk4"}、{"gnome-text-editor", "gimp"}）适用于被更新的依赖者需要新版依赖的情况。

            --argstr order topological

    请注意，排序需要实例化每个软件包并向 Nix store 查询其依赖，因此在软件包数量较多时会非常慢。
  '';

  # 将匹配到的软件包转换为 update.py 所需的对象。
  packageData =
    { package, attrPath }:
    let
      updateScript = get-script package;
    in
    {
      name = package.name;
      pname = lib.getName package;
      oldVersion = lib.getVersion package;
      updateScript = map builtins.toString (lib.toList (updateScript.command or updateScript));
      supportedFeatures = updateScript.supportedFeatures or [ ];
      attrPath = updateScript.attrPath or attrPath;
    };

  # 供 update.py 使用的数据 JSON 文件。
  packagesJson = pkgs.writeText "packages.json" (builtins.toJSON (map packageData packages));

  optionalArgs =
    lib.optional (max-workers != null) "--max-workers=${max-workers}"
    ++ lib.optional (keep-going == "true") "--keep-going"
    ++ lib.optional (commit == "true") "--commit"
    ++ lib.optional (skip-prompt == "true") "--skip-prompt"
    ++ lib.optional (order != null) "--order=${order}";

  args = [ packagesJson ] ++ optionalArgs;

in
pkgs.stdenv.mkDerivation {
  name = "nixpkgs-update-script";
  buildCommand = ''
    echo ""
    echo "----------------------------------------------------------------"
    echo ""
    echo "无法使用 \`nix-build\` 更新软件包"
    echo ""
    echo "${helpText}"
    echo "----------------------------------------------------------------"
    exit 1
  '';
  shellHook = ''
    unset shellHook # 避免污染嵌套 shell
    exec ${pkgs.python3.interpreter} ${./update.py} ${builtins.concatStringsSep " " args}
  '';
  nativeBuildInputs = [
    pkgs.git
    pkgs.nix
    pkgs.cacert
  ];
}