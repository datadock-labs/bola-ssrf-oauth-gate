import fs from 'node:fs';
import path from 'node:path';
import {
  getBasename,
  getExtension,
  isBinaryBuffer,
  isIgnoredPath,
  normalizeLineEndings,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.java', '.kt', '.go', '.cs']);
const CONFIG_EXTS = new Set(['.yml', '.yaml', '.json', '.properties', '.env', '.conf']);

export function classifyFile(relPath) {
  const posix = toPosixPath(relPath);
  const lower = posix.toLowerCase();
  const base = getBasename(lower);
  const ext = getExtension(lower);

  const isCodeFile = CODE_EXTS.has(ext);
  const isConfigFile =
    CONFIG_EXTS.has(ext) &&
    base !== 'package.json' &&
    base !== 'tsconfig.json' &&
    base !== '.datadock-policy.json' &&
    !lower.includes('.github/workflows/');

  return {
    ext,
    isCodeFile,
    isConfigFile,
  };
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  const meta = classifyFile(relPath);
  if (!meta.isCodeFile && !meta.isConfigFile) return null;

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      isBinary: true,
      skippedLarge: true,
      size: stat.size,
      ...meta,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const content = isBinary ? '' : normalizeLineEndings(buffer.toString('utf8'));
  return {
    path: toPosixPath(relPath),
    content,
    isBinary,
    skippedLarge: false,
    size: buffer.length,
    ...meta,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(targetPath, config = {}) {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  const files = [];

  if (stat.isFile()) {
    const entry = readFileEntry(resolved, path.basename(resolved));
    if (entry) files.push(entry);
    return {
      mode: 'scan',
      rootDir: path.dirname(resolved),
      files,
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Scan path is neither a file nor a directory: ${resolved}`);
  }

  const ignorePaths = config.ignorePaths || [];
  walkDirectory(resolved, resolved, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolved,
    files,
  };
}
