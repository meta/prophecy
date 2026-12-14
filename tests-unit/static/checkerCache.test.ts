/**
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

import * as ts from "typescript";
import { getCachedTypeChecker } from "../../src/static/checkerCache";
import { parseSource, parseSourceForAnalysis } from "../../src/static/parser";

function createProgram(source: ts.SourceFile, declarations = ""): ts.Program {
    const options: ts.CompilerOptions = { noLib: true, types: [], strict: true };
    const host = ts.createCompilerHost(options);
    host.getSourceFile = (name) => {
        if (name === source.fileName) return source;
        if (name === "environment.d.ts") {
            return ts.createSourceFile(name, declarations, ts.ScriptTarget.ES2020, true);
        }
        return undefined;
    };
    return ts.createProgram([source.fileName, "environment.d.ts"], options, host);
}

function parse(source: string): ts.SourceFile {
    return ts.createSourceFile("checker-cache.ts", source, ts.ScriptTarget.ES2020, true);
}

function findNode<T extends ts.Node>(source: ts.SourceFile, predicate: (node: ts.Node) => node is T): T {
    let result: T | undefined;
    const visit = (node: ts.Node): void => {
        if (result) return;
        if (predicate(node)) result = node;
        else node.forEachChild(visit);
    };
    visit(source);
    if (!result) throw new Error("Expected AST node was not found");
    return result;
}

describe("checker query cache", () => {
    it("reuses resolved and missing symbols without changing the underlying checker", () => {
        const source = parse("const known = 1; known; missing;");
        const raw = createProgram(source).getTypeChecker();
        const known = (source.statements[1] as ts.ExpressionStatement).expression;
        const missing = (source.statements[2] as ts.ExpressionStatement).expression;
        const lookup = jest.spyOn(raw, "getSymbolAtLocation");
        const cached = getCachedTypeChecker(raw);

        const symbol = cached.getSymbolAtLocation(known);
        expect(symbol?.getName()).toBe("known");
        expect(cached.getSymbolAtLocation(known)).toBe(symbol);
        expect(cached.getSymbolAtLocation(missing)).toBeUndefined();
        expect(cached.getSymbolAtLocation(missing)).toBeUndefined();
        expect(lookup).toHaveBeenCalledTimes(2);
        expect(raw.getSymbolAtLocation).toBe(lookup);
        expect(getCachedTypeChecker(raw)).toBe(cached);
        expect(getCachedTypeChecker(cached)).toBe(cached);
    });

    it("reuses types, contextual types, and qualified names", () => {
        const source = parse('export const record: {value: string} = {value: "text"};');
        const raw = createProgram(source).getTypeChecker();
        const declaration = findNode(source, ts.isVariableDeclaration);
        const initializer = findNode(source, ts.isObjectLiteralExpression);
        const typeLookup = jest.spyOn(raw, "getTypeAtLocation");
        const contextLookup = jest.spyOn(raw, "getContextualType");
        const nameLookup = jest.spyOn(raw, "getFullyQualifiedName");
        const cached = getCachedTypeChecker(raw);

        const type = cached.getTypeAtLocation(declaration.name);
        expect(cached.getTypeAtLocation(declaration.name)).toBe(type);
        const contextual = cached.getContextualType(initializer);
        expect(contextual).toBeDefined();
        expect(cached.getContextualType(initializer)).toBe(contextual);
        const symbol = cached.getSymbolAtLocation(declaration.name)!;
        const name = cached.getFullyQualifiedName(symbol);
        expect(name).toContain("record");
        expect(cached.getFullyQualifiedName(symbol)).toBe(name);
        expect(typeLookup).toHaveBeenCalledTimes(1);
        expect(contextLookup).toHaveBeenCalledTimes(1);
        expect(nameLookup).toHaveBeenCalledTimes(1);
    });

    it("preserves signature candidate outputs and argument-count overrides", () => {
        const source = parse(`
            declare function choose(value: string): string;
            declare function choose(value: number, other: number): number;
            choose("text");
        `);
        const raw = createProgram(source).getTypeChecker();
        const call = findNode(source, ts.isCallExpression);
        const expectedCandidates: ts.Signature[] = [];
        const expected = raw.getResolvedSignature(call, expectedCandidates);
        expect(expectedCandidates.length).toBeGreaterThan(0);
        const lookup = jest.spyOn(raw, "getResolvedSignature");
        const cached = getCachedTypeChecker(raw);

        expect(cached.getResolvedSignature(call)).toBe(expected);
        expect(cached.getResolvedSignature(call)).toBe(expected);
        expect(lookup).toHaveBeenCalledTimes(1);
        const candidates: ts.Signature[] = [];
        expect(cached.getResolvedSignature(call, candidates)).toBe(expected);
        expect(candidates).toEqual(expectedCandidates);
        expect(cached.getResolvedSignature(call, undefined, 1)).toBe(expected);
        expect(lookup).toHaveBeenCalledTimes(3);
        expect(lookup).toHaveBeenLastCalledWith(call, undefined, 1);
    });

    it("isolates semantic results for programs that share the same AST", () => {
        const source = parse("value;");
        const expression = (source.statements[0] as ts.ExpressionStatement).expression;
        const first = getCachedTypeChecker(createProgram(source, "declare const value: string;").getTypeChecker());
        const second = getCachedTypeChecker(createProgram(source, "declare const value: number;").getTypeChecker());

        expect(first.typeToString(first.getTypeAtLocation(expression))).toBe("string");
        expect(second.typeToString(second.getTypeAtLocation(expression))).toBe("number");
        expect(first.typeToString(first.getTypeAtLocation(expression))).toBe("string");
        expect(first.getSymbolAtLocation(expression)).not.toBe(second.getSymbolAtLocation(expression));
    });

    it("uses the cache for public and internal inline parsing", () => {
        for (const parseSourceFile of [parseSource, parseSourceForAnalysis]) {
            const parsed = parseSourceFile("const value = 1;");
            expect(parsed.checker).toBe(getCachedTypeChecker(parsed.program.getTypeChecker()));
        }
    });
});
