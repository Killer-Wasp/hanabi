import { useState } from 'react';
import {
  Accordion,
  Alert,
  Button,
  Group,
  NumberInput,
  Paper,
  Select,
  SimpleGrid,
  Stack,
  TagsInput,
  Text,
  TextInput,
} from '@mantine/core';
import { IconAlertTriangle, IconCode, IconPlus, IconTrash } from '@tabler/icons-react';
import styles from './ClassificationVisualEditor.module.css';
import {
  appendClassificationYamlNode,
  inspectClassificationYaml,
  removeClassificationYamlNode,
  setClassificationYamlValue,
  type YamlPath,
} from './classificationModel';

interface ClassificationVisualEditorProps {
  source: string;
  disabled: boolean;
  onChange: (source: string) => void;
  onUseCode: () => void;
}

const leafOperators = [
  { value: 'field_present', label: 'Field exists' },
  { value: 'any_of', label: 'Any field exists' },
  { value: 'equals', label: 'Equals' },
  { value: 'matches', label: 'Matches regex' },
  { value: 'in', label: 'Is one of' },
  { value: 'any', label: 'Any group' },
  { value: 'all', label: 'All group' },
  { value: 'not', label: 'Exclude group' },
];

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown>
    : null;
}

function asString(value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value : fallback;
}

function changeLeafOperator(source: string, path: YamlPath, nextKind: string, kind: string, value: unknown): string {
  const current = asRecord(value);
  const args = asRecord(current?.[kind]);
  const currentField = kind === 'field_present'
    ? asString(current?.[kind])
    : kind === 'any_of' && Array.isArray(current?.[kind])
      ? String((current?.[kind] as unknown[])[0] ?? '')
    : asString(args?.field);
  const currentValue = kind === 'any_of'
    ? (Array.isArray(current?.[kind]) ? current?.[kind] as unknown[] : [])
    : args?.value ?? args?.values;
  let nextValue: unknown;
  if (nextKind === 'any' || nextKind === 'all') nextValue = [];
  else if (nextKind === 'not') nextValue = { any: [{ field_present: 'event.type' }] };
  else if (nextKind === 'field_present') nextValue = currentField || (Array.isArray(currentValue) ? String(currentValue[0] ?? '') : String(currentValue ?? ''));
  else if (nextKind === 'any_of') nextValue = Array.isArray(currentValue) ? currentValue : [String(currentValue ?? '')].filter(Boolean);
  else if (nextKind === 'in') nextValue = { field: currentField, values: Array.isArray(currentValue) ? currentValue : [String(currentValue ?? '')] };
  else nextValue = { field: currentField, value: Array.isArray(currentValue) ? String(currentValue[0] ?? '') : String(currentValue ?? '') };
  return setClassificationYamlValue(source, path, { [nextKind]: nextValue });
}

export function ClassificationVisualEditor({ source, disabled, onChange, onUseCode }: ClassificationVisualEditorProps) {
  const parsed = inspectClassificationYaml(source);
  const [editError, setEditError] = useState('');

  function apply(edit: () => string) {
    try {
      onChange(edit());
      setEditError('');
    } catch (reason) {
      setEditError(reason instanceof Error ? reason.message : 'This visual edit could not be applied.');
    }
  }

  if (parsed.error) {
    return (
      <Alert color="orange" icon={<IconAlertTriangle size={16} />}>
        <Stack gap="xs">
          <Text size="sm">Visual mode cannot read this draft. The YAML text is unchanged.</Text>
          <Text size="xs" c="dimmed">{parsed.error}</Text>
          <Button size="xs" variant="light" leftSection={<IconCode size={14} />} onClick={onUseCode}>Open Code to fix YAML</Button>
        </Stack>
      </Alert>
    );
  }

  const root = asRecord(parsed.document.toJS());
  const schemaList = Array.isArray(root?.schemas) ? root.schemas : [];

  return (
    <fieldset disabled={disabled} style={{ border: 0, margin: 0, padding: 0, minWidth: 0 }}>
    <Stack gap="sm">
      {editError && <Alert color="orange" icon={<IconAlertTriangle size={16} />} onClose={() => setEditError('')} withCloseButton>{editError}</Alert>}
      <Group justify="space-between">
        <Text size="sm" c="dimmed">{schemaList.length} signatures · duplicate names are allowed as separate match rules</Text>
        <Button size="xs" variant="light" leftSection={<IconPlus size={14} />} onClick={() => apply(() => appendClassificationYamlNode(source, ['schemas'], { name: 'custom_log', specificity: 50, match: [{ field_present: 'event.type' }] }))}>
          Add signature
        </Button>
      </Group>
      <Accordion multiple keepMounted={false} variant="separated">
        {schemaList.map((entry, index) => {
          const signature = asRecord(entry) ?? {};
          const name = asString(signature.name, `Signature ${index + 1}`);
          const matches = Array.isArray(signature.match) ? signature.match : [];
          return (
            <Accordion.Item key={`schema-${index}`} value={`schema-${index}`}>
              <Accordion.Control>
                <Group gap="xs" wrap="nowrap">
                  <Text fw={600} className="mono">{name}</Text>
                  <Text size="xs" c="dimmed">{String(signature.specificity ?? '—')} priority · {matches.length} conditions</Text>
                </Group>
              </Accordion.Control>
              <Accordion.Panel>
                <Stack gap="sm">
                  <SimpleGrid cols={{ base: 1, sm: 2 }}>
                    <TextInput
                      label="Log type name"
                      value={asString(signature.name)}
                      onChange={(event) => apply(() => setClassificationYamlValue(source, ['schemas', index, 'name'], event.currentTarget.value))}
                    />
                    <NumberInput
                      label="Specificity"
                      description="Higher values win when signatures overlap."
                      value={typeof signature.specificity === 'number' ? signature.specificity : 50}
                      min={1}
                      max={0xffffffff}
                      step={1}
                      allowDecimal={false}
                      allowNegative={false}
                      onChange={(value) => apply(() => setClassificationYamlValue(source, ['schemas', index, 'specificity'], Number(value || 1)))}
                    />
                  </SimpleGrid>
                  <Group justify="space-between">
                    <Text size="sm" fw={600}>Match conditions</Text>
                    <Button size="xs" variant="subtle" leftSection={<IconPlus size={14} />} onClick={() => apply(() => Array.isArray(signature.match)
                      ? appendClassificationYamlNode(source, ['schemas', index, 'match'], { field_present: 'event.type' })
                      : setClassificationYamlValue(source, ['schemas', index, 'match'], [{ field_present: 'event.type' }]))}>
                      Add condition
                    </Button>
                  </Group>
                  {matches.length === 0 && <Text size="xs" c="dimmed">Add a match condition for this signature.</Text>}
                  <Stack gap="xs">
                    {matches.map((predicate, matchIndex) => (
                      <PredicateEditor
                        key={`schema-${index}-match-${matchIndex}`}
                        value={predicate}
                        path={['schemas', index, 'match', matchIndex]}
                        sequencePath={['schemas', index, 'match']}
                        index={matchIndex}
                        depth={0}
                        source={source}
                        apply={apply}
                        onUseCode={onUseCode}
                      />
                    ))}
                  </Stack>
                  <Button color="red" size="xs" variant="subtle" leftSection={<IconTrash size={14} />} onClick={() => apply(() => removeClassificationYamlNode(source, ['schemas'], index))}>
                    Delete signature
                  </Button>
                </Stack>
              </Accordion.Panel>
            </Accordion.Item>
          );
        })}
      </Accordion>
    </Stack>
    </fieldset>
  );
}

interface PredicateEditorProps {
  value: unknown;
  path: YamlPath;
  sequencePath: YamlPath;
  index: number;
  depth: number;
  source: string;
  apply: (edit: () => string) => void;
  onUseCode: () => void;
}

function PredicateEditor({ value, path, sequencePath, index, depth, source, apply, onUseCode }: PredicateEditorProps) {
  const record = asRecord(value);
  const kind = record ? Object.keys(record)[0] : '';
  const inner = kind ? record?.[kind] : undefined;
  const inputPath = [...path, kind];
  const groupItems = Array.isArray(inner) ? inner : null;

  if (kind === 'any' || kind === 'all') {
    if (!groupItems) return <UnsupportedPredicate onUseCode={onUseCode} />;
    return (
      <Paper withBorder p="sm" ml={depth > 0 ? 'md' : 0}>
        <Group justify="space-between" mb="xs">
          <Text size="sm" fw={600}>{kind === 'any' ? 'Match any condition' : 'Match all conditions'}</Text>
          <Group gap="xs">
            <Select
              aria-label="Group condition logic"
              w={138}
              size="xs"
              value={kind}
              data={[{ value: 'any', label: 'Any match' }, { value: 'all', label: 'All matches' }]}
              onChange={(nextKind) => {
                if (nextKind) apply(() => setClassificationYamlValue(source, path, { [nextKind]: inner }));
              }}
            />
            <Button size="compact-xs" variant="subtle" leftSection={<IconPlus size={13} />} onClick={() => apply(() => appendClassificationYamlNode(source, inputPath, { field_present: 'event.type' }))}>Add</Button>
            {index >= 0 && <Button size="compact-xs" color="red" variant="subtle" leftSection={<IconTrash size={13} />} onClick={() => apply(() => removeClassificationYamlNode(source, sequencePath, index))} aria-label="Delete condition group" />}
          </Group>
        </Group>
        <Stack gap="xs">
          {groupItems.map((child, childIndex) => (
            <PredicateEditor
              key={`${path.join('.')}-${childIndex}`}
              value={child}
              path={[...inputPath, childIndex]}
              sequencePath={inputPath}
              index={childIndex}
              depth={depth + 1}
              source={source}
              apply={apply}
              onUseCode={onUseCode}
            />
          ))}
        </Stack>
      </Paper>
    );
  }

  if (kind === 'not') {
    const childRecord = asRecord(inner);
    const childKind = childRecord ? Object.keys(childRecord)[0] : '';
    const childList = childKind ? childRecord?.[childKind] : undefined;
    if (!childKind || !Array.isArray(childList)) return <UnsupportedPredicate onUseCode={onUseCode} />;
    return (
      <Paper withBorder p="sm" ml={depth > 0 ? 'md' : 0}>
        <Group justify="space-between" mb="xs">
          <Text size="sm" fw={600}>Exclude condition</Text>
          <Button size="compact-xs" color="red" variant="subtle" leftSection={<IconTrash size={13} />} onClick={() => apply(() => removeClassificationYamlNode(source, sequencePath, index))}>Delete</Button>
        </Group>
        <PredicateEditor
          value={{ [childKind]: childList }}
          path={inputPath}
          sequencePath={[...inputPath, childKind]}
          index={-1}
          depth={depth + 1}
          source={source}
          apply={apply}
          onUseCode={onUseCode}
        />
      </Paper>
    );
  }

  if (kind === 'field_present') {
    return (
      <Paper withBorder p="xs">
        <Group className={styles.conditionRow} align="end" wrap="wrap">
          <Select
            aria-label="Condition operator"
            w={{ base: '100%', sm: 142 }}
            value={kind}
            data={leafOperators}
            onChange={(nextKind) => { if (nextKind && nextKind !== kind) apply(() => changeLeafOperator(source, path, nextKind, kind, value)); }}
          />
          <TextInput className={styles.conditionInput} label="Field must exist" value={asString(inner)} style={{ flex: 1 }} onChange={(event) => apply(() => setClassificationYamlValue(source, inputPath, event.currentTarget.value))} />
          <Button size="compact-sm" color="red" variant="subtle" leftSection={<IconTrash size={14} />} onClick={() => apply(() => removeClassificationYamlNode(source, sequencePath, index))} aria-label="Delete condition" />
        </Group>
      </Paper>
    );
  }

  if (kind === 'any_of') {
    return (
      <Paper withBorder p="xs">
        <Group className={styles.conditionRow} align="end" wrap="wrap">
          <Select
            aria-label="Condition operator"
            w={{ base: '100%', sm: 142 }}
            value={kind}
            data={leafOperators}
            onChange={(nextKind) => { if (nextKind && nextKind !== kind) apply(() => changeLeafOperator(source, path, nextKind, kind, value)); }}
          />
          <TagsInput
            className={styles.conditionInput}
            label="Any of these fields must exist"
            description="Press Enter after each field path."
            value={Array.isArray(inner) ? inner.map((entry) => String(entry)) : []}
            style={{ flex: 1 }}
            onChange={(values) => apply(() => setClassificationYamlValue(source, inputPath, values))}
          />
          <Button size="compact-sm" color="red" variant="subtle" leftSection={<IconTrash size={14} />} onClick={() => apply(() => removeClassificationYamlNode(source, sequencePath, index))} aria-label="Delete condition" />
        </Group>
      </Paper>
    );
  }

  if (kind === 'equals' || kind === 'matches' || kind === 'in') {
    const args = asRecord(inner);
    if (!args) return <UnsupportedPredicate onUseCode={onUseCode} />;
    const field = asString(args.field);
    const hasValues = kind === 'in';
    const valuePath = [...inputPath, hasValues ? 'values' : 'value'];
    return (
      <Paper withBorder p="xs">
        <Group className={styles.conditionRow} align="end" wrap="wrap">
          <Select
            aria-label="Condition operator"
            w={{ base: '100%', sm: 142 }}
            value={kind}
            data={[
              { value: 'equals', label: 'Equals' },
              { value: 'matches', label: 'Matches regex' },
              { value: 'in', label: 'Is one of' },
            ]}
            onChange={(nextKind) => {
              if (nextKind && nextKind !== kind) {
                const nextArgs = nextKind === 'in'
                  ? { field, values: [String(args.value ?? '')] }
                  : { field, value: String(Array.isArray(args.values) ? args.values[0] ?? '' : args.values ?? args.value ?? '') };
                apply(() => setClassificationYamlValue(source, path, { [nextKind]: nextArgs }));
              }
            }}
          />
          <TextInput className={styles.conditionInput} label="Field" value={field} style={{ flex: 1 }} onChange={(event) => apply(() => setClassificationYamlValue(source, [...inputPath, 'field'], event.currentTarget.value))} />
          {hasValues ? <TagsInput
            className={styles.conditionInput}
            label={hasValues ? 'Allowed values (comma separated)' : kind === 'matches' ? 'Regular expression' : 'Expected value'}
            description="Press Enter after each value."
            value={Array.isArray(args.values) ? args.values.map((entry) => String(entry)) : []}
            style={{ flex: 1.5 }}
            onChange={(values) => apply(() => setClassificationYamlValue(source, valuePath, values))}
          /> : <TextInput
            className={styles.conditionInput}
            label={kind === 'matches' ? 'Regular expression' : 'Expected value'}
            value={asString(args.value, String(args.value ?? ''))}
            style={{ flex: 1.5 }}
            onChange={(event) => apply(() => setClassificationYamlValue(source, valuePath, event.currentTarget.value))}
          />}
          <Button size="compact-sm" color="red" variant="subtle" leftSection={<IconTrash size={14} />} onClick={() => apply(() => removeClassificationYamlNode(source, sequencePath, index))} aria-label="Delete condition" />
        </Group>
      </Paper>
    );
  }

  return (
    <Paper withBorder p="xs">
      <Group justify="space-between">
        <Text size="sm" c="dimmed">This predicate uses a YAML form that the visual editor does not support.</Text>
        <Group gap="xs">
          <Button size="xs" variant="light" leftSection={<IconCode size={13} />} onClick={onUseCode}>Edit in Code</Button>
          <Button size="compact-sm" color="red" variant="subtle" leftSection={<IconTrash size={14} />} onClick={() => apply(() => removeClassificationYamlNode(source, sequencePath, index))} aria-label="Delete condition" />
        </Group>
      </Group>
    </Paper>
  );
}

function UnsupportedPredicate({ onUseCode }: { onUseCode: () => void }) {
  return (
    <Alert color="gray" icon={<IconCode size={15} />}>
      <Group justify="space-between">
        <Text size="xs">Edit this nested predicate in Code to preserve its YAML structure.</Text>
        <Button size="compact-xs" variant="light" onClick={onUseCode}>Open Code</Button>
      </Group>
    </Alert>
  );
}
