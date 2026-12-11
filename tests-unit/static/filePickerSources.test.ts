/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import * as path from "path";
import { analyze } from "../../src/static/analyzer";
import { vscodeExtensionSpec } from "../../src/static/spec/vscodeExtension";

function analyzeSource(source: string, typed = true) {
    return analyze({
        source,
        fileName: typed ? path.join(__dirname, "file-picker-input.ts") : "/no-types/file-picker-input.ts",
        spec: vscodeExtensionSpec,
        maxDepth: 5,
        outputFormat: "json",
    });
}

function analyzeBody(body: string, typed = true) {
    return analyzeSource(
        `import * as vscode from "vscode";
         import { exec, execFile } from "child_process";
         export async function activate() { ${body} }`,
        typed,
    );
}

describe("VS Code file-picker sources", () => {
    it.each([true, false])("tracks open-dialog URI properties with package types=%s", async (typed) => {
        const result = await analyzeBody(
            `
            const files = await vscode.window.showOpenDialog({ canSelectMany: true });
            if (!files?.length) return;
            exec("tool " + files[0].fsPath);
            exec("tool " + files[1].path);
        `,
            typed,
        );
        expect(result.findings).toHaveLength(2);
        expect(result.findings.every((finding) => finding.source.pattern === "vscode.window.showOpenDialog")).toBe(
            true,
        );
        expect(result.findings.every((finding) => finding.sink.name === "exec")).toBe(true);
        expect(result.syntaxErrors).toEqual([]);
        expect(result.skippedEntryPoints).toEqual([]);
    });

    it("tracks selected directories and save-dialog URI results", async () => {
        const result = await analyzeBody(`
            const folders = await vscode.window.showOpenDialog({ canSelectFolders: true });
            if (folders?.length) exec("tool " + folders[0].fsPath);
            const destination = await vscode.window.showSaveDialog({});
            if (destination) exec("tool " + destination.fsPath);
        `);
        expect(result.findings).toHaveLength(2);
        expect(new Set(result.findings.map((finding) => finding.source.pattern))).toEqual(
            new Set(["vscode.window.showOpenDialog", "vscode.window.showSaveDialog"]),
        );
    });

    it.each([true, false])(
        "preserves file-picker taint through fulfillment callbacks with package types=%s",
        async (typed) => {
            const result = await analyzeBody(
                `
            vscode.window.showOpenDialog({}).then(files => {
                if (!files) return;
                const [selected] = files;
                exec("tool " + selected.fsPath);
            });
            vscode.window.showSaveDialog({}).then(destination => {
                if (!destination) return;
                const {fsPath: outputPath} = destination;
                execFile("tool", [outputPath], () => {});
            });
        `,
                typed,
            );
            expect(result.findings).toHaveLength(2);
            expect(new Set(result.findings.map((finding) => finding.sink.name))).toEqual(
                new Set(["exec", "execFile_args"]),
            );
        },
    );

    it.each([true, false])("recognizes imported window and method aliases with package types=%s", async (typed) => {
        const result = await analyzeSource(
            `
            import { window as editorWindow } from "vscode";
            import { exec } from "child_process";
            export async function activate() {
                const choose = editorWindow.showOpenDialog;
                const files = await choose({});
                exec("tool " + files?.[0].fsPath);
                const destination = await editorWindow.showSaveDialog({});
                exec("tool " + destination?.fsPath);
            }
        `,
            typed,
        );
        expect(result.findings).toHaveLength(2);
        expect(new Set(result.findings.map((finding) => finding.source.pattern))).toEqual(
            new Set(["vscode.window.showOpenDialog", "vscode.window.showSaveDialog"]),
        );
    });

    it("keeps rejected errors separate from selected URI values", async () => {
        const result = await analyzeBody(`
            vscode.window.showOpenDialog({}).catch(error => exec(String(error)));
            vscode.window.showSaveDialog({}).then(
                selected => exec("fixed command"),
                error => exec(String(error)),
            );
        `);
        expect(result.findings).toHaveLength(0);
    });

    it("does not taint fixed commands or dialog options", async () => {
        const result = await analyzeBody(`
            const options = {title: "fixed", defaultUri: vscode.Uri.file("/tmp/fixed")};
            await vscode.window.showOpenDialog(options);
            await vscode.window.showSaveDialog(options);
            exec(options.title);
            exec(options.defaultUri.fsPath);
            exec("fixed command");
        `);
        expect(result.findings).toHaveLength(0);
    });

    it("does not retain taint after replacing the selected path", async () => {
        const result = await analyzeBody(`
            let selected = (await vscode.window.showOpenDialog({}))?.[0].fsPath;
            selected = "/tmp/fixed";
            exec("tool " + selected);
            let destination = (await vscode.window.showSaveDialog({}))?.fsPath;
            destination = "/tmp/fixed";
            exec("tool " + destination);
        `);
        expect(result.findings).toHaveLength(0);
    });

    it.each([true, false])("rejects local API lookalikes with package types=%s", async (typed) => {
        const result = await analyzeSource(
            `
            import { exec } from "child_process";
            const vscode = {window: {
                showOpenDialog: async (_options: any) => [{fsPath: "/tmp/fixed"}],
                showSaveDialog: async (_options: any) => ({fsPath: "/tmp/fixed"}),
            }};
            export async function activate() {
                exec((await vscode.window.showOpenDialog({}))[0].fsPath);
                exec((await vscode.window.showSaveDialog({})).fsPath);
            }
        `,
            typed,
        );
        expect(result.findings).toHaveLength(0);
    });

    it("rejects a shadowed window even when the real API is imported", async () => {
        const result = await analyzeSource(`
            import * as vscode from "vscode";
            import { exec } from "child_process";
            export async function activate() {
                const window = {showOpenDialog: async () => [{fsPath: "fixed"}]};
                exec((await window.showOpenDialog())[0].fsPath);
            }
        `);
        expect(result.findings).toHaveLength(0);
    });
});
