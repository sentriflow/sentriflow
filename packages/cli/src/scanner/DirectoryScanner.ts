// packages/cli/src/scanner/DirectoryScanner.ts

import { scanPathWithFallback, windowsHostPathError } from '../security/scanPath';
import { readdir, stat } from 'fs/promises';
import { basename, join, resolve, extname, relative } from 'path';
import { realpathSync, existsSync, statSync } from 'fs';
import { isLayoutExcluded, MAX_CONFIG_SIZE, REPOSITORY_LAYOUT_FILE } from '@sentriflow/core';
import type { ScanLayout } from '../repositoryLayout';

/**
 * Options for directory scanning.
 */
export interface DirectoryScanOptions {
    /** Scan directories recursively */
    recursive?: boolean;
    /** Glob patterns to match (e.g., '*.txt', '*.cfg') */
    patterns?: string[];
    /** File extensions to include (without dot, e.g., 'txt', 'cfg') */
    extensions?: string[];
    /** Maximum file size to include */
    maxFileSize?: number;
    /** Maximum depth for recursive scanning (default: 100) */
    maxDepth?: number;
    /** Base directories for security boundary check */
    allowedBaseDirs?: string[];
    /** Exclude patterns (glob-like) */
    exclude?: string[];
    /** Exclude patterns (regex) - FR-001: JavaScript regular expressions */
    excludePatterns?: RegExp[];
    /** Optional capture repository mapping, scoped to this scan root. */
    layout?: ScanLayout;
}

/**
 * Result of a directory scan.
 */
export interface DirectoryScanResult {
    /**
     * Successfully discovered files (canonical paths), sorted in code-unit
     * order of the path so every runtime and filesystem lists them alike.
     */
    files: string[];
    /** Discovered symlink paths relative to the scan root, keyed by canonical file. */
    aliases: Map<string, string[]>;
    /** Errors encountered during scanning */
    errors: ScanError[];
    /** Directories that were scanned */
    scannedDirs: string[];
    /** Relative paths omitted before scanning, one entry per pruned subtree. */
    layoutExcluded?: string[];
}

/**
 * Error encountered during scanning.
 */
export interface ScanError {
    path: string;
    message: string;
}

/**
 * Default file extensions for network configuration files.
 */
export const DEFAULT_CONFIG_EXTENSIONS = [
    'txt', 'cfg', 'conf', 'config',
    'ios', 'junos', 'eos', 'nxos',
    'routeros', 'rsc', 'vyos', 'panos', 'xml',
    'sros', 'vrp', 'exos', 'voss',
];

/**
 * Orders strings by UTF-16 code units (the default sort order), independent of locale.
 */
function compareCodeUnits(a: string, b: string): number {
    return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Normalizes path separators for cross-platform comparison.
 */
function normalizeSeparators(p: string): string {
    return p.replace(/\\/g, '/');
}

/**
 * Checks if a path is within allowed directories.
 */
function isWithinBounds(filePath: string, allowedBaseDirs?: string[]): boolean {
    if (!allowedBaseDirs || allowedBaseDirs.length === 0) {
        return true;
    }

    const normalizedPath = normalizeSeparators(filePath);

    return allowedBaseDirs.some(baseDir => {
        try {
            const canonicalBase = realpathSync(resolve(baseDir));
            const normalizedBase = normalizeSeparators(canonicalBase);
            return (
                normalizedPath === normalizedBase ||
                normalizedPath.startsWith(normalizedBase + '/')
            );
        } catch (error) {
            // Log error for debugging (base directory resolution failure)
            const errorType = error instanceof Error ? error.name : 'Unknown';
            if (process.env.DEBUG) {
                console.error(`[DirectoryScanner] Failed to resolve base directory: ${errorType}`, error);
            }
            return false;
        }
    });
}

/**
 * Simple glob pattern matching.
 * Supports: * (any chars), ? (single char), ** (recursive dir match)
 */
function matchesPattern(fileName: string, pattern: string): boolean {
    // Convert glob pattern to regex
    const regexPattern = pattern
        .replace(/[.+^${}()|[\]\\]/g, '\\$&') // Escape special regex chars
        .replace(/\*\*/g, '{{GLOBSTAR}}')      // Placeholder for **
        .replace(/\*/g, '[^/]*')               // * matches anything except /
        .replace(/\?/g, '.')                   // ? matches single char
        .replace(/{{GLOBSTAR}}/g, '.*');       // ** matches anything

    const regex = new RegExp(`^${regexPattern}$`, 'i');
    return regex.test(fileName);
}

/**
 * Checks if a file matches any of the given patterns.
 */
function matchesAnyPattern(fileName: string, patterns: string[]): boolean {
    if (patterns.length === 0) return true;
    return patterns.some(pattern => matchesPattern(fileName, pattern));
}

/**
 * Checks if a path matches any exclude pattern (glob).
 */
function isExcluded(relativePath: string, excludePatterns: string[]): boolean {
    if (excludePatterns.length === 0) return false;
    return excludePatterns.some(pattern => matchesPattern(relativePath, pattern));
}

/**
 * Result of regex pattern validation.
 */
export interface RegexValidationResult {
    /** Whether the pattern is valid */
    valid: boolean;
    /** Compiled RegExp if valid */
    regex?: RegExp;
    /** Error message if invalid */
    error?: string;
}

/**
 * Validates a regex pattern string and compiles it to a RegExp.
 * FR-003: Validate regex patterns at startup with clear error messages.
 *
 * @param pattern - The regex pattern string to validate
 * @returns Validation result with compiled regex or error message
 */
export function validateRegexPattern(pattern: string): RegexValidationResult {
    try {
        const regex = new RegExp(pattern);
        return { valid: true, regex };
    } catch (error) {
        const message = error instanceof Error ? error.message : 'Invalid regex pattern';
        return { valid: false, error: message };
    }
}

/**
 * Checks if a file path should be excluded based on regex patterns.
 * FR-004: Patterns are matched against relative file path from scanned directory.
 *
 * @param relativePath - Relative path from the scanned directory (forward slashes)
 * @param patterns - Array of compiled RegExp patterns
 * @returns true if the path matches any pattern and should be excluded
 */
export function isExcludedByRegex(relativePath: string, patterns: RegExp[]): boolean {
    if (patterns.length === 0 || relativePath === '') return false;
    return patterns.some(pattern => pattern.test(relativePath));
}

/**
 * Scans a directory for configuration files.
 *
 * @param dirPath - Path to the directory to scan
 * @param options - Scanning options
 * @returns Scan result with discovered files and any errors
 */
export async function scanDirectory(
    dirPath: string,
    options: DirectoryScanOptions = {}
): Promise<DirectoryScanResult> {
    const {
        recursive = false,
        patterns = [],
        extensions = DEFAULT_CONFIG_EXTENSIONS,
        maxFileSize = MAX_CONFIG_SIZE,
        maxDepth = 100,
        allowedBaseDirs,
        exclude = [],
        excludePatterns = [],
        layout,
    } = options;

    const result: DirectoryScanResult = {
        files: [],
        aliases: new Map(),
        errors: [],
        scannedDirs: [],
    };

    // Resolve and validate the directory path
    let canonicalDir: string;
    try {
        canonicalDir = realpathSync(resolve(dirPath));
    } catch {
        result.errors.push({
            path: dirPath,
            message: 'Directory not found or inaccessible',
        });
        return result;
    }

    // Security: Check if directory is within bounds
    if (!isWithinBounds(canonicalDir, allowedBaseDirs)) {
        result.errors.push({
            path: dirPath,
            message: 'Directory is outside allowed directories',
        });
        return result;
    }

    // Exclude the layout itself even under --glob '*'. Check both the visible path
    // and link targets, so an alias cannot reintroduce a pruned backup subtree.
    function skipLayoutEntry(target: string, visiblePath: string): boolean {
        if (basename(target) === REPOSITORY_LAYOUT_FILE || target === layout?.file) return true;
        if (!layout || !isLayoutExcluded(layout.definition, normalizeSeparators(relative(canonicalDir, target)))) return false;
        (result.layoutExcluded ??= []).push(visiblePath);
        return true;
    }

    // Internal recursive scan function
    async function scan(currentDir: string, depth: number, basePath: string): Promise<void> {
        if (depth > maxDepth) {
            result.errors.push({
                path: currentDir,
                message: `Maximum scan depth (${maxDepth}) exceeded`,
            });
            return;
        }

        result.scannedDirs.push(currentDir);

        let entries: string[];
        try {
            // readdir order depends on the filesystem and the runtime
            entries = (await readdir(currentDir)).sort(compareCodeUnits);
        } catch (error) {
            result.errors.push({
                path: currentDir,
                message: `Failed to read directory: ${error instanceof Error ? error.message : 'Unknown error'}`,
            });
            return;
        }

        for (const entry of entries) {
            const fullPath = join(currentDir, entry);
            const relativePath = join(basePath, entry);
            // Normalize path separators for cross-platform regex matching (FR-004)
            const normalizedRelativePath = normalizeSeparators(relativePath);

            // Check exclusion patterns (glob)
            if (isExcluded(normalizedRelativePath, exclude)) {
                continue;
            }

            // Check exclusion patterns (regex) - FR-001, FR-002
            if (isExcludedByRegex(normalizedRelativePath, excludePatterns)) {
                continue;
            }

            if (skipLayoutEntry(fullPath, normalizedRelativePath)) continue;

            let stats;
            try {
                stats = await stat(fullPath);
                if (layout && recursive && stats.isDirectory()) {
                    const target = realpathSync(fullPath);
                    if (target !== fullPath && skipLayoutEntry(target, normalizedRelativePath)) continue;
                }
            } catch {
                result.errors.push({
                    path: fullPath,
                    message: 'Failed to stat file',
                });
                continue;
            }

            if (stats.isDirectory()) {
                // Recursively scan subdirectories if enabled
                if (recursive) {
                    await scan(fullPath, depth + 1, relativePath);
                }
            } else if (stats.isFile()) {
                // Check file extension
                const ext = extname(entry).toLowerCase().slice(1); // Remove leading dot
                const hasValidExtension = extensions.length === 0 || extensions.includes(ext);

                // Check pattern match
                const matchesPatterns = matchesAnyPattern(entry, patterns);

                // Check file size
                const withinSizeLimit = stats.size <= maxFileSize;

                if (hasValidExtension && matchesPatterns && withinSizeLimit) {
                    // Security: Verify file is within bounds (handles symlinks)
                    try {
                        const canonicalFile = realpathSync(fullPath);
                        if (canonicalFile !== fullPath && skipLayoutEntry(canonicalFile, normalizedRelativePath)) continue;
                        if (isWithinBounds(canonicalFile, allowedBaseDirs)) {
                            result.files.push(canonicalFile);
                            if (canonicalFile !== fullPath) {
                                const aliases = result.aliases.get(canonicalFile);
                                if (aliases) aliases.push(relativePath);
                                else result.aliases.set(canonicalFile, [relativePath]);
                            }
                        } else {
                            result.errors.push({
                                path: fullPath,
                                message: 'File symlink points outside allowed directories',
                            });
                        }
                    } catch {
                        result.errors.push({
                            path: fullPath,
                            message: 'Failed to resolve file path',
                        });
                    }
                } else if (!withinSizeLimit) {
                    result.errors.push({
                        path: fullPath,
                        message: `File exceeds size limit (${stats.size} > ${maxFileSize})`,
                    });
                }
            }
        }
    }

    await scan(canonicalDir, 0, '');

    // Canonical paths of symlinked files need not follow the traversal order.
    result.files.sort(compareCodeUnits);

    return result;
}

/**
 * Validates that a path is a directory.
 */
export function validateDirectoryPath(
    dirPath: string,
    allowedBaseDirs?: string[]
): { valid: boolean; canonicalPath?: string; error?: string } {
    try {
        // Block UNC paths
        if (dirPath.startsWith('\\\\') || dirPath.startsWith('//')) {
            return {
                valid: false,
                error: 'Network (UNC) paths are not allowed',
            };
        }

        const hostPathError = windowsHostPathError(dirPath);
        if (hostPathError) return { valid: false, error: hostPathError };
        const absolutePath = resolve(scanPathWithFallback(dirPath));

        // Check if exists
        if (!existsSync(absolutePath)) {
            return { valid: false, error: `Directory not found: ${dirPath}` };
        }

        // Resolve symlinks
        let canonicalPath: string;
        try {
            canonicalPath = realpathSync(absolutePath);
        } catch {
            return { valid: false, error: 'Failed to resolve path' };
        }

        // Verify it's a directory
        const stats = statSync(canonicalPath);
        if (!stats.isDirectory()) {
            return { valid: false, error: 'Path is not a directory' };
        }

        // Security: Check bounds
        if (!isWithinBounds(canonicalPath, allowedBaseDirs)) {
            return {
                valid: false,
                error: 'Directory is outside allowed directories',
            };
        }

        return { valid: true, canonicalPath };
    } catch {
        return { valid: false, error: 'Path validation failed' };
    }
}
