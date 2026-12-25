import type { ComponentProps } from "react";
import { useAccessibleDescription } from "./shared";

type InputProps = ComponentProps<"input">;

function GuidedInput({ title, ...props }: InputProps & { title: string }) {
  const { controlProps, descriptionProps } = useAccessibleDescription();
  return (
    <>
      <input
        placeholder=" "
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        {...props}
        {...controlProps}
        onInvalid={(event) => {
          event.preventDefault();
          const field = event.currentTarget;
          if (!field.form || field.form.querySelector(":invalid") === field)
            field.focus();
        }}
      />
      <small className="field-tip" {...descriptionProps}>
        {title}
      </small>
    </>
  );
}

export function KeyField({
  reserved,
  ...props
}: InputProps & { reserved?: boolean }) {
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
