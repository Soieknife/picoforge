from graphlib import TopologicalSorter
from pathlib import Path
from typing import Any, Final, Generator, Literal
import argparse
import asyncio
import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile


Order = Literal["arbitrary", "reverse-topological", "topological"]


FAKE_DEPENDENCY_FOR_INDEPENDENT_PACKAGES: Final[str] = (
    "::fake_dependency_for_independent_packages"
)


class CalledProcessError(Exception):
    process: asyncio.subprocess.Process
    stderr: bytes | None


class UpdateFailedException(Exception):
    pass


def eprint(*args: Any, **kwargs: Any) -> None:
    print(*args, file=sys.stderr, **kwargs)


async def check_subprocess_output(*args: str, **kwargs: Any) -> bytes:
    """
    模拟 subprocess.run 函数的 check 与 capture_output 参数。
    """
    process = await asyncio.create_subprocess_exec(*args, **kwargs)
    # 必须使用 communicate() 而非 wait()，因为操作系统管道缓冲区
    # 可能被填满进而导致死锁。
    stdout, stderr = await process.communicate()

    if process.returncode != 0:
        error = CalledProcessError()
        error.process = process
        error.stderr = stderr

        raise error

    return stdout


async def nix_instantiate(attr_path: str) -> Path:
    out = await check_subprocess_output(
        "nix-instantiate",
        "-A",
        attr_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    drv = out.decode("utf-8").strip().split("!", 1)[0]

    return Path(drv)


async def nix_query_requisites(drv: Path) -> list[Path]:
    requisites = await check_subprocess_output(
        "nix-store",
        "--query",
        "--requisites",
        str(drv),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    drv_str = str(drv)

    return [
        Path(requisite)
        for requisite in requisites.decode("utf-8").splitlines()
        # 避免自环。
        if requisite != drv_str
    ]


async def attr_instantiation_worker(
    semaphore: asyncio.Semaphore,
    attr_path: str,
) -> tuple[Path, str]:
    async with semaphore:
        eprint(f"正在实例化 {attr_path}……")
        return (await nix_instantiate(attr_path), attr_path)


async def requisites_worker(
    semaphore: asyncio.Semaphore,
    drv: Path,
) -> tuple[Path, list[Path]]:
    async with semaphore:
        eprint(f"正在获取 {drv} 的必要依赖……")
        return (drv, await nix_query_requisites(drv))


def requisites_to_attrs(
    drv_attr_paths: dict[Path, str],
    requisites: list[Path],
) -> set[str]:
    """
    将一批 `.drv` 集合转换为属性路径集合。
    不对应我们要更新的任何软件包的派生将被丢弃。
    """
    return {
        drv_attr_paths[requisite]
        for requisite in requisites
        if requisite in drv_attr_paths
    }


def reverse_edges(graph: dict[str, set[str]]) -> dict[str, set[str]]:
    """
    翻转有向图的边。

    在更新集合中没有任何依赖关系的软件包
    将被加入 `FAKE_DEPENDENCY_FOR_INDEPENDENT_PACKAGES` 节点。
    """

    reversed_graph: dict[str, set[str]] = {}
    for dependent, dependencies in graph.items():
        dependencies = dependencies or {FAKE_DEPENDENCY_FOR_INDEPENDENT_PACKAGES}
        for dependency in dependencies:
            reversed_graph.setdefault(dependency, set()).add(dependent)

    return reversed_graph


def get_independent_sorter(
    packages: list[dict],
) -> TopologicalSorter[str]:
    """
    返回一个把所有软件包都视为相互独立的排序器，
    这样它们就可以并行更新。
    """

    attr_deps: dict[str, set[str]] = {
        package["attrPath"]: set() for package in packages
    }
    sorter = TopologicalSorter(attr_deps)
    sorter.prepare()

    return sorter


async def get_topological_sorter(
    max_workers: int,
    packages: list[dict],
    reverse_order: bool,
) -> tuple[TopologicalSorter[str], list[dict]]:
    """
    返回一个按拓扑序或逆拓扑序返回软件包的排序器，
    分别确保某个包在其依赖之前或之后更新。
    """

    semaphore = asyncio.Semaphore(max_workers)

    drv_attr_paths = dict(
        await asyncio.gather(
            *(
                attr_instantiation_worker(semaphore, package["attrPath"])
                for package in packages
            )
        )
    )

    drv_requisites = await asyncio.gather(
        *(requisites_worker(semaphore, drv) for drv in drv_attr_paths.keys())
    )

    attr_deps = {
        drv_attr_paths[drv]: requisites_to_attrs(drv_attr_paths, requisites)
        for drv, requisites in drv_requisites
    }

    if reverse_order:
        attr_deps = reverse_edges(attr_deps)

    # 根据拓扑顺序调整软件包次序
    ordered = list(TopologicalSorter(attr_deps).static_order())
    packages = sorted(packages, key=lambda package: ordered.index(package["attrPath"]))

    sorter = TopologicalSorter(attr_deps)
    sorter.prepare()

    return sorter, packages


async def run_update_script(
    nixpkgs_root: str,
    merge_lock: asyncio.Lock,
    temp_dir: tuple[str, str] | None,
    package: dict,
    keep_going: bool,
) -> None:
    worktree: str | None = None

    update_script_command = package["updateScript"]

    if temp_dir is not None:
        worktree, _branch = temp_dir

        # 更新前确保工作树干净。
        await check_subprocess_output(
            "git",
            "reset",
            "--hard",
            "--quiet",
            "HEAD",
            cwd=worktree,
        )

        # 更新脚本可以用 $(dirname $0) 获取自身位置，但我们希望
        # 它们的副本在 git 工作树中运行，而不是在主 nixpkgs 仓库中。
        update_script_command = map(
            lambda arg: re.sub(r"^{0}".format(re.escape(nixpkgs_root)), worktree, arg),
            update_script_command,
        )

    eprint(f" - {package['name']}：正在更新……")

    try:
        update_info = await check_subprocess_output(
            "env",
            f"UPDATE_NIX_NAME={package['name']}",
            f"UPDATE_NIX_PNAME={package['pname']}",
            f"UPDATE_NIX_OLD_VERSION={package['oldVersion']}",
            f"UPDATE_NIX_ATTR_PATH={package['attrPath']}",
            *update_script_command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=worktree,
        )
        await merge_changes(merge_lock, package, update_info, temp_dir)
    except KeyboardInterrupt as e:
        eprint("正在取消……")
        raise asyncio.exceptions.CancelledError()
    except CalledProcessError as e:
        eprint(f" - {package['name']}：错误")
        if e.stderr is not None:
            eprint()
            eprint(
                f"--- 显示 {package['name']} 的错误日志 ----------------------"
            )
            eprint()
            eprint(e.stderr.decode("utf-8"))
            with open(f"{package['pname']}.log", "wb") as logfile:
                logfile.write(e.stderr)
            eprint()
            eprint(
                f"--- 显示 {package['name']} 的错误日志 ----------------------"
            )

        if not keep_going:
            raise UpdateFailedException(
                f"{package['name']} 的更新脚本失败，退出码为 {e.process.returncode}"
            )


@contextlib.contextmanager
def make_worktree() -> Generator[tuple[str, str], None, None]:
    with tempfile.TemporaryDirectory() as wt:
        branch_name = f"update-{os.path.basename(wt)}"
        target_directory = f"{wt}/nixpkgs"

        subprocess.run(["git", "worktree", "add", "-b", branch_name, target_directory])
        try:
            yield (target_directory, branch_name)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", target_directory])
            subprocess.run(["git", "branch", "-D", branch_name])


async def commit_changes(
    name: str,
    merge_lock: asyncio.Lock,
    worktree: str,
    branch: str,
    changes: list[dict],
) -> None:
    for change in changes:
        # Git 一次只能处理一个索引操作。
        async with merge_lock:
            await check_subprocess_output("git", "add", *change["files"], cwd=worktree)
            commit_message = "{attrPath}: {oldVersion} -> {newVersion}".format(**change)
            if "commitMessage" in change:
                commit_message = change["commitMessage"]
            elif "commitBody" in change:
                commit_message = commit_message + "\n\n" + change["commitBody"]
            await check_subprocess_output(
                "git",
                "commit",
                "--quiet",
                "-m",
                commit_message,
                cwd=worktree,
            )
            await check_subprocess_output("git", "cherry-pick", branch)


async def check_changes(
    package: dict,
    worktree: str,
    update_info: bytes,
) -> list[dict]:
    if "commit" in package["supportedFeatures"]:
        changes = json.loads(update_info)
    else:
        changes = [{}]

    # 当只有一个变更时尝试补全缺失的属性。
    if len(changes) == 1:
        # 更新器提供的动态数据优先于 passthru.updateScript 中的静态数据。
        if "attrPath" not in changes[0]:
            # update.nix 总会传入 attrPath
            changes[0]["attrPath"] = package["attrPath"]

        if "oldVersion" not in changes[0]:
            # update.nix 总会传入 oldVersion
            changes[0]["oldVersion"] = package["oldVersion"]

        if "newVersion" not in changes[0]:
            attr_path = changes[0]["attrPath"]
            obtain_new_version_output = await check_subprocess_output(
                "nix-instantiate",
                "--expr",
                f"with import ./. {{}}; {attr_path}.version",
                "--eval",
                "--strict",
                "--json",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=worktree,
            )
            changes[0]["newVersion"] = json.loads(
                obtain_new_version_output.decode("utf-8")
            )

        if "files" not in changes[0]:
            changed_files_output = await check_subprocess_output(
                "git",
                "diff",
                "--name-only",
                "HEAD",
                stdout=asyncio.subprocess.PIPE,
                cwd=worktree,
            )
            changed_files = changed_files_output.splitlines()
            changes[0]["files"] = changed_files

            if len(changed_files) == 0:
                return []

    return changes


async def merge_changes(
    merge_lock: asyncio.Lock,
    package: dict,
    update_info: bytes,
    temp_dir: tuple[str, str] | None,
) -> None:
    if temp_dir is not None:
        worktree, branch = temp_dir
        changes = await check_changes(package, worktree, update_info)

        if len(changes) > 0:
            await commit_changes(package["name"], merge_lock, worktree, branch, changes)
        else:
            eprint(f" - {package['name']}：完成，无改动。")
    else:
        eprint(f" - {package['name']}：完成。")


async def updater(
    nixpkgs_root: str,
    temp_dir: tuple[str, str] | None,
    merge_lock: asyncio.Lock,
    packages_to_update: asyncio.Queue[dict | None],
    keep_going: bool,
    commit: bool,
) -> None:
    while True:
        package = await packages_to_update.get()
        if package is None:
            # 收到哨兵，工作完成。
            return

        if not ("commit" in package["supportedFeatures"] or "attrPath" in package):
            temp_dir = None

        await run_update_script(nixpkgs_root, merge_lock, temp_dir, package, keep_going)

        packages_to_update.task_done()


async def populate_queue(
    attr_packages: dict[str, dict],
    sorter: TopologicalSorter[str],
    packages_to_update: asyncio.Queue[dict | None],
    num_workers: int,
) -> None:
    """
    持续用满足排序要求的软件包填充队列。
    若使用拓扑顺序，软件包会分批出现：无依赖的包先被处理并从排序器中移除。
    使用 `order="none"` 时，所有软件包会同时入队。
    """

    # 填满更新队列，
    while sorter.is_active():
        ready_packages = list(sorter.get_ready())
        eprint(f"正在将 {len(ready_packages)} 个软件包组成的批次加入队列")
        for package in ready_packages:
            if package == FAKE_DEPENDENCY_FOR_INDEPENDENT_PACKAGES:
                continue
            await packages_to_update.put(attr_packages[package])
        await packages_to_update.join()
        sorter.done(*ready_packages)

    # 添加哨兵，每个工作线程一个。
    # 工作线程从队列中取到哨兵后即终止。
    for i in range(num_workers):
        await packages_to_update.put(None)


async def start_updates(
    max_workers: int,
    keep_going: bool,
    commit: bool,
    attr_packages: dict[str, dict],
    sorter: TopologicalSorter[str],
) -> None:
    merge_lock = asyncio.Lock()
    packages_to_update: asyncio.Queue[dict | None] = asyncio.Queue()

    with contextlib.ExitStack() as stack:
        temp_dirs: list[tuple[str, str] | None] = []

        # 工作线程数量不要超过软件包数量。
        num_workers = min(max_workers, len(attr_packages))

        nixpkgs_root_output = await check_subprocess_output(
            "git",
            "rev-parse",
            "--show-toplevel",
            stdout=asyncio.subprocess.PIPE,
        )
        nixpkgs_root = nixpkgs_root_output.decode("utf-8").strip()

        # 使用自动提交时设置临时目录。
        for i in range(num_workers):
            temp_dir = stack.enter_context(make_worktree()) if commit else None
            temp_dirs.append(temp_dir)

        queue_task = populate_queue(
            attr_packages,
            sorter,
            packages_to_update,
            num_workers,
        )

        # 为每个临时目录准备更新工作线程。
        # 同一时刻最多有 `num_workers` 个 run_update_script 在运行。
        updater_tasks = [
            updater(
                nixpkgs_root,
                temp_dir,
                merge_lock,
                packages_to_update,
                keep_going,
                commit,
            )
            for temp_dir in temp_dirs
        ]

        tasks = asyncio.gather(
            *updater_tasks,
            queue_task,
        )

        try:
            # 启动更新工作线程。
            await tasks
        except asyncio.exceptions.CancelledError:
            # 当一个工作线程被取消时，也取消其他线程。
            tasks.cancel()
        except UpdateFailedException as e:
            # 当某个工作线程失败时取消其他线程，因为只有在 keep_going 为 false 时才会抛出此异常。
            tasks.cancel()
            eprint(e)
            sys.exit(1)


async def main(
    max_workers: int,
    keep_going: bool,
    commit: bool,
    packages_path: str,
    skip_prompt: bool,
    order: Order,
) -> None:
    with open(packages_path) as f:
        packages = json.load(f)

    if order != "arbitrary":
        eprint("正在对软件包排序……")
        reverse_order = order == "reverse-topological"
        sorter, packages = await get_topological_sorter(
            max_workers,
            packages,
            reverse_order,
        )
    else:
        sorter = get_independent_sorter(packages)

    attr_packages = {package["attrPath"]: package for package in packages}

    eprint()
    eprint("即将为以下软件包运行更新：")
    for package in packages:
        eprint(f" - {package['name']}")
    eprint()

    confirm = "" if skip_prompt else input("按回车键继续……")

    if confirm == "":
        eprint()
        eprint("正在更新：")

        await start_updates(max_workers, keep_going, commit, attr_packages, sorter)

        eprint()
        eprint("软件包更新完成！")
        sys.exit()
    else:
        eprint("已中止！")
        sys.exit(130)


parser = argparse.ArgumentParser(description="更新软件包")
parser.add_argument(
    "--max-workers",
    "-j",
    dest="max_workers",
    type=int,
    help="并发运行的更新数量",
    nargs="?",
    default=4,
)
parser.add_argument(
    "--keep-going",
    "-k",
    dest="keep_going",
    action="store_true",
    help="首次失败后不停止",
)
parser.add_argument(
    "--commit",
    "-c",
    dest="commit",
    action="store_true",
    help="提交更改",
)
parser.add_argument(
    "--order",
    dest="order",
    default="arbitrary",
    choices=["arbitrary", "reverse-topological", "topological"],
    help="根据依赖关系对软件包排序",
)
parser.add_argument(
    "packages",
    help="包含软件包名称列表及其更新脚本的 JSON 文件",
)
parser.add_argument(
    "--skip-prompt",
    "-s",
    dest="skip_prompt",
    action="store_true",
    help="遇到提示时不停止等待",
)

if __name__ == "__main__":
    args = parser.parse_args()

    try:
        asyncio.run(
            main(
                args.max_workers,
                args.keep_going,
                args.commit,
                args.packages,
                args.skip_prompt,
                args.order,
            )
        )
    except KeyboardInterrupt as e:
        # 同样在主循环之外取消。
        sys.exit(130)