/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import { execFileSync, execSync } from "child_process";
import * as vscode from "vscode";

function printPath(filePath: string): string {
    return execSync('printf "%s" "' + filePath + '"', { encoding: "utf8" });
}

function printPathSafely(filePath: string): string {
    return execFileSync("printf", ["%s", filePath], { encoding: "utf8" });
}

export function activate() {
    vscode.commands.registerCommand("demo.open", async () => {
        const files = await vscode.window.showOpenDialog({ canSelectMany: false });
        if (files?.length) return printPath(files[0].fsPath);
        return undefined;
    });
    vscode.commands.registerCommand("demo.save", () =>
        vscode.window.showSaveDialog({}).then(destination => {
            if (destination) return printPath(destination.fsPath);
            return undefined;
        }),
    );
    vscode.commands.registerCommand("demo.openSafe", async () => {
        const files = await vscode.window.showOpenDialog({ canSelectMany: false });
        if (files?.length) return printPathSafely(files[0].fsPath);
        return undefined;
    });
    vscode.commands.registerCommand("demo.saveSafe", () =>
        vscode.window.showSaveDialog({}).then(destination => {
            if (destination) return printPathSafely(destination.fsPath);
            return undefined;
        }),
    );
}
