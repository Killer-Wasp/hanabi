import { useEffect, useRef } from 'react';
import type * as Monaco from 'monaco-editor';
import EditorWorker from 'monaco-editor/esm/vs/editor/editor.worker?worker';
import YamlWorker from './yaml.worker?worker';
import { configureMonacoYaml } from 'monaco-yaml';

interface YamlCodeEditorProps {
  value: string;
  colorScheme: 'light' | 'dark';
  disabled: boolean;
  visible: boolean;
  onChange: (value: string) => void;
}

type MonacoWithEnvironment = typeof globalThis & {
  MonacoEnvironment?: { getWorker: (_moduleId: string, label: string) => Worker };
};

let yamlConfiguration: ReturnType<typeof configureMonacoYaml> | null = null;

/** Locally bundled Monaco YAML editor. */
export function YamlCodeEditor({ value, colorScheme, disabled, visible, onChange }: YamlCodeEditorProps) {
  const elementRef = useRef<HTMLDivElement>(null);
  const editorRef = useRef<Monaco.editor.IStandaloneCodeEditor | null>(null);
  const modelRef = useRef<Monaco.editor.ITextModel | null>(null);
  const monacoRef = useRef<typeof import('monaco-editor') | null>(null);
  const onChangeRef = useRef(onChange);
  const valueRef = useRef(value);
  const colorSchemeRef = useRef(colorScheme);
  const disabledRef = useRef(disabled);
  const suppressChangeRef = useRef(false);

  useEffect(() => { onChangeRef.current = onChange; }, [onChange]);
  useEffect(() => { valueRef.current = value; }, [value]);
  useEffect(() => { colorSchemeRef.current = colorScheme; }, [colorScheme]);
  useEffect(() => { disabledRef.current = disabled; }, [disabled]);

  useEffect(() => {
    let cancelled = false;
    let disposeChange: Monaco.IDisposable | null = null;
    async function mountEditor() {
      const monaco = await import('monaco-editor');
      if (cancelled || !elementRef.current) return;
      const globalMonaco = globalThis as MonacoWithEnvironment;
      globalMonaco.MonacoEnvironment = {
        getWorker: (_moduleId, label) => label === 'yaml' ? new YamlWorker() : new EditorWorker(),
      };
      yamlConfiguration ??= configureMonacoYaml(monaco, {
          enableSchemaRequest: false,
          validate: true,
        });
      monacoRef.current = monaco;
      const model = monaco.editor.createModel(valueRef.current, 'yaml', monaco.Uri.parse('file:///schemas.yaml'));
      const editor = monaco.editor.create(elementRef.current, {
        model,
        automaticLayout: true,
        minimap: { enabled: false },
        scrollBeyondLastLine: false,
        wordWrap: 'on',
        fontSize: 13,
        tabSize: 2,
        occurrencesHighlight: 'off',
        selectionHighlight: false,
        theme: colorSchemeRef.current === 'dark' ? 'vs-dark' : 'vs',
        readOnly: disabledRef.current,
        ariaLabel: 'Schema classification YAML code editor',
      });
      disposeChange = editor.onDidChangeModelContent(() => {
        if (!suppressChangeRef.current) onChangeRef.current(editor.getValue());
      });
      editorRef.current = editor;
      modelRef.current = model;
    }
    void mountEditor();
    return () => {
      cancelled = true;
      disposeChange?.dispose();
      editorRef.current?.dispose();
      modelRef.current?.dispose();
      editorRef.current = null;
      modelRef.current = null;
      monacoRef.current = null;
    };
  }, []);

  useEffect(() => {
    const model = modelRef.current;
    if (model && model.getValue() !== value) {
      suppressChangeRef.current = true;
      model.setValue(value);
      suppressChangeRef.current = false;
    }
  }, [value]);

  useEffect(() => {
    editorRef.current?.updateOptions({ readOnly: disabled });
  }, [disabled]);

  useEffect(() => {
    if (visible) editorRef.current?.layout();
  }, [visible]);

  useEffect(() => {
    monacoRef.current?.editor.setTheme(colorScheme === 'dark' ? 'vs-dark' : 'vs');
  }, [colorScheme]);

  return <div ref={elementRef} className="classification-monaco" style={{ height: 460, minHeight: 280 }} />;
}
