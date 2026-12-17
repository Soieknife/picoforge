#!/bin/sh
set -e

dnf install -y tito git gh

git config --global --add safe.directory /workspace
git config --global user.email 'git@suyogtandel.in'
git config --global user.name 'Suyog Tandel'

git remote set-url origin https://x-access-token:$GITHUB_TOKEN@github.com/$GITHUB_REPOSITORY.git

git reset --hard HEAD
git clean -fd

git fetch origin main
git rebase origin/main

CARGO_FILE="Cargo.toml"
NEW_VERSION=$(grep -m 1 '^version' "$CARGO_FILE" | sed -E 's/.*"([0-9]+\.[0-9]+\.[0-9]+)".*/\1/')

CURRENT_SPEC_VERSION=$(grep -m 1 '^Version:' picoforge.spec | awk '{print $2}')
CURRENT_SPEC_RELEASE=$(grep -m 1 '^Release:' picoforge.spec | awk '{print $2}' | sed 's/%{?dist}//')

echo "Cargo 版本：$NEW_VERSION"
echo "Spec 版本：$CURRENT_SPEC_VERSION"
echo "Spec 发布号：$CURRENT_SPEC_RELEASE"

if [ "$NEW_VERSION" != "$CURRENT_SPEC_VERSION" ]; then
    echo "检测到新版本，将发布号重置为 1。"
    NEW_RELEASE=1
    sed -i "s/^Version:.*/Version:        $NEW_VERSION/" picoforge.spec
else
    echo "版本一致，递增发布号。"
    NEW_RELEASE=$((CURRENT_SPEC_RELEASE + 1))
fi

# 持续递增，直到找到尚不存在的标签
while git rev-parse "picoforge-${NEW_VERSION}-${NEW_RELEASE}" >/dev/null 2>&1; do
    echo "标签 picoforge-${NEW_VERSION}-${NEW_RELEASE} 已存在，正在递增……"
    NEW_RELEASE=$((NEW_RELEASE + 1))
done

sed -i "s/^Release:.*/Release:        ${NEW_RELEASE}%{?dist}/" picoforge.spec

BRANCH_NAME="spec-sync/${NEW_VERSION}-${NEW_RELEASE}"
git checkout -b "$BRANCH_NAME"

if git diff --quiet picoforge.spec; then
    echo "spec 文件无改动。"
    CHANGES_MADE=false
else
    git add picoforge.spec
    git commit -m "chore: sync spec to $NEW_VERSION-$NEW_RELEASE [skip ci]"
    CHANGES_MADE=true
fi

tito tag --offline --accept-auto-changelog --keep-version
git push origin "$BRANCH_NAME" --follow-tags

if [ "$CHANGES_MADE" = true ]; then
    gh pr create --base main --head "$BRANCH_NAME" --title "chore: sync spec to $NEW_VERSION-$NEW_RELEASE" --body "由发布工作流自动同步 spec/标签。"
fi