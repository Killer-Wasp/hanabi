import { describe, expect, it } from 'vitest';
import { parseDocument } from 'yaml';
import {
  appendClassificationYamlNode,
  inspectClassificationYaml,
  removeClassificationYamlNode,
  setClassificationYamlValue,
} from './classificationModel';

const nestedYaml = `# shipped signatures
schemas:
  - name: vendor_events # custom label
    specificity: 60
    match:
      - any:
          - equals: { field: event.kind, value: process }
          - not:
              all:
                - field_present: event.suppressed
`;

describe('classification visual document model', () => {
  it('preserves comments and nested predicate semantics when a visual field changes', () => {
    const updated = setClassificationYamlValue(nestedYaml, ['schemas', 0, 'name'], 'renamed');
    const yaml = parseDocument(updated);

    expect(updated).toContain('# shipped signatures');
    expect(updated).toContain('# custom label');
    expect(yaml.toJS()).toEqual({
      schemas: [{
        name: 'renamed',
        specificity: 60,
        match: [{
          any: [
            { equals: { field: 'event.kind', value: 'process' } },
            { not: { all: [{ field_present: 'event.suppressed' }] } },
          ],
        }],
      }],
    });
  });

  it('keeps duplicate schema names as distinct visual signatures', () => {
    const source = `${nestedYaml}\n  - name: vendor_events\n    specificity: 50\n    match:\n      - field_present: source\n`;
    const visual = inspectClassificationYaml(source);

    expect(visual.error).toBeNull();
    expect(visual.signatures.map(({ name }) => name)).toEqual(['vendor_events', 'vendor_events']);
  });

  it('adds and removes sequence nodes without dropping neighboring conditions', () => {
    const added = appendClassificationYamlNode(nestedYaml, ['schemas', 0, 'match'], { field_present: 'host.name' });
    const visual = inspectClassificationYaml(added);
    expect(visual.signatures[0]?.matchCount).toBe(2);

    const removed = removeClassificationYamlNode(added, ['schemas', 0, 'match'], 1);
    expect(inspectClassificationYaml(removed).signatures[0]?.matchCount).toBe(1);
  });

  it('reports invalid YAML references without discarding their source text', () => {
    const source = 'schemas: [*missing]\n';
    const visual = inspectClassificationYaml(source);

    expect(visual.error).toBeTruthy();
    expect(source).toBe('schemas: [*missing]\n');
  });
});
