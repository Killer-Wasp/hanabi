import { isSeq, parseDocument, stringify, type Document } from 'yaml';

export type YamlPath = Array<string | number>;

export interface VisualSignature {
  name: string;
  specificity: number;
  matchCount: number;
}

export interface ClassificationDocument {
  document: Document;
  signatures: VisualSignature[];
  error: string | null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

/** Parses a signature document without serializing or changing its source text. */
export function inspectClassificationYaml(source: string): ClassificationDocument {
  const document = parseDocument(source);
  if (document.errors.length > 0) {
    return {
      document,
      signatures: [],
      error: document.errors.map((issue) => issue.message).join('\n'),
    };
  }

  let root: Record<string, unknown> | null;
  try {
    root = asRecord(document.toJS());
  } catch (error) {
    return {
      document,
      signatures: [],
      error: error instanceof Error ? error.message : 'YAML references could not be resolved.',
    };
  }
  const schemas = root?.schemas;
  if (!Array.isArray(schemas)) {
    return { document, signatures: [], error: "The document needs a top-level 'schemas' list." };
  }

  const signatures = schemas.map((schema) => {
    const entry = asRecord(schema);
    const match = entry?.match;
    return {
      name: typeof entry?.name === 'string' ? entry.name : '',
      specificity: typeof entry?.specificity === 'number' ? entry.specificity : 50,
      matchCount: Array.isArray(match) ? match.length : 0,
    };
  });
  return { document, signatures, error: null };
}

/** Applies one AST edit and serializes the resulting YAML document. */
export function updateClassificationYaml(
  source: string,
  update: (document: Document) => void,
): string {
  const document = parseDocument(source);
  if (document.errors.length > 0) {
    throw new Error('Fix YAML syntax in Code before editing it visually.');
  }
  update(document);
  return stringify(document);
}

/** Replaces one value in the YAML syntax tree while retaining document comments. */
export function setClassificationYamlValue(
  source: string,
  path: YamlPath,
  value: unknown,
): string {
  return updateClassificationYaml(source, (document) => document.setIn(path, value));
}

/** Adds a schema or predicate node to an existing YAML sequence. */
export function appendClassificationYamlNode(
  source: string,
  sequencePath: YamlPath,
  value: unknown,
): string {
  return updateClassificationYaml(source, (document) => {
    const sequence = document.getIn(sequencePath, true);
    if (!isSeq(sequence)) {
      throw new Error('This YAML section cannot be edited as a list. Open Code to inspect it.');
    }
    sequence.add(value);
  });
}

/** Removes a schema or predicate node from an existing YAML sequence. */
export function removeClassificationYamlNode(
  source: string,
  sequencePath: YamlPath,
  index: number,
): string {
  return updateClassificationYaml(source, (document) => {
    const sequence = document.getIn(sequencePath, true);
    if (!isSeq(sequence)) {
      throw new Error('This YAML section cannot be edited as a list. Open Code to inspect it.');
    }
    sequence.delete(index);
  });
}
