export function deploymentAction({
  apply,
  rollback,
  app,
}: {
  apply?: boolean;
  rollback?: number;
  app?: string;
}) {
  return apply
    ? "Apply changes"
    : rollback
      ? "Roll back"
      : app
        ? "Redeploy release"
        : "Review deployment";
}
