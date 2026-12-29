import { useEffect, useId, useRef, useState, type ComponentProps } from "react";

type InputProps = ComponentProps<"input">;

export function GuidedInput({
  emptyMessage,
  title,
  ref,
  "aria-describedby": callerDescribedBy,
  onInvalid,
  onChange,
  onBlur,
  ...props
}: InputProps & { title: string; emptyMessage?: string }) {
  const id = useId();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [issue, setIssue] = useState<"missing" | "format" | null>(null);
  const invalid = issue !== null;
  const validate = (field: HTMLInputElement) =>
    setIssue(
      field.validity.valid
        ? null
        : field.validity.valueMissing
          ? "missing"
          : "format",
    );

  useEffect(() => {
    const form = inputRef.current?.form;
    if (!form) return;
    const handleReset = () => setIssue(null);
    form.addEventListener("reset", handleReset);
    return () => form.removeEventListener("reset", handleReset);
  }, []);

  useEffect(() => {
    const field = inputRef.current;
    if (!field) return;
    if (field.validity.valid) {
      setIssue(null);
    } else if (field.value !== "") {
      validate(field);
    }
  }, [props.value, props.pattern]);

  const describedBy =
    [callerDescribedBy, invalid ? id : undefined].filter(Boolean).join(" ") ||
    undefined;

  const assignRef = (node: HTMLInputElement | null) => {
    inputRef.current = node;
    if (typeof ref === "function") ref(node);
    else if (ref) ref.current = node;
  };

  return (
    <>
      <input
        placeholder=" "
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        {...props}
        ref={assignRef}
        aria-invalid={invalid ? "true" : undefined}
        aria-describedby={describedBy}
        onInvalid={(event) => {
          event.preventDefault();
          const field = event.currentTarget;
          validate(field);
          if (!field.form || field.form.querySelector(":invalid") === field)
            field.focus();
          onInvalid?.(event);
        }}
        onChange={(event) => {
          const field = event.currentTarget;
          if (field.validity.valid) setIssue(null);
          else if (field.value !== "" || invalid) validate(field);
          onChange?.(event);
        }}
        onBlur={(event) => {
          const field = event.currentTarget;
          if (field.value !== "" || invalid) validate(field);
          onBlur?.(event);
        }}
      />
      <small className={invalid ? "field-tip" : "field-tip sr-only"} id={id}>
        {invalid
          ? issue === "missing" && emptyMessage
            ? emptyMessage
            : title
          : null}
      </small>
    </>
  );
}

export function KeyField({
  reserved,
  ...props
}: InputProps & { reserved?: boolean; emptyMessage?: string }) {
  return (
    <GuidedInput
      required
      maxLength={40}
      pattern={(reserved ? "(?!neosco-launcher$)" : "") + "[a-z][a-z0-9\\-]*"}
      title={
        "Start with a lowercase letter. Use lowercase letters, digits and hyphens." +
        (reserved ? " The key neosco-launcher is reserved." : "")
      }
      {...props}
    />
  );
}

export function UsernameField(props: InputProps) {
  return (
    <GuidedInput
      required
      maxLength={48}
      emptyMessage="Enter a username."
      pattern="[A-Za-z0-9][A-Za-z0-9._\-]*"
      title="Start with a letter or digit. Use letters, numbers, periods, underscores or hyphens."
      {...props}
    />
  );
}

export function VariableName({
  duplicate,
  ...props
}: InputProps & { duplicate?: boolean }) {
  return (
    <GuidedInput
      required
      maxLength={64}
      pattern={duplicate ? "(?!)" : "[A-Z][A-Z0-9_]*"}
      title={
        duplicate
          ? "Each variable needs a unique name."
          : "Start with an uppercase letter. Use uppercase letters, digits and underscores."
      }
      {...props}
    />
  );
}

export function BaseURL(props: InputProps) {
  return (
    <GuidedInput
      type="url"
      required
      pattern={String.raw`https://[^\s@\\?#\/]+(?:/[^\s\\?#]*)?`}
      title="Use an HTTPS address without a username, password, query or fragment."
      {...props}
    />
  );
}

export function PublicAPI(props: InputProps) {
  return (
    <GuidedInput
      name="api"
      pattern={String.raw`(?:/(?!/)|https://[^\s@\\?#\/]+(?:/|$))[^\s\\?#]*`}
      title="Use a path starting with / or an HTTPS address. Leave out credentials, queries and fragments."
      placeholder="/example/api/"
      {...props}
    />
  );
}

export function HealthPath(props: InputProps) {
  return (
    <GuidedInput
      name="health"
      required
      pattern={String.raw`/(?!/)[^\\?# ]*`}
      title="Start with a single slash. Leave out the hostname, spaces, query and fragment."
      placeholder="/health"
      {...props}
    />
  );
}
