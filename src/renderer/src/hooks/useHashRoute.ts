import { useEffect, useState } from "react";

function currentPath(): string {
  const hash = window.location.hash.replace(/^#/, "");
  return hash || "/";
}

export function useHashRoute(): [string, (path: string) => void] {
  const [path, setPath] = useState(currentPath);

  useEffect(() => {
    const handleChange = () => setPath(currentPath());
    window.addEventListener("hashchange", handleChange);
    return () => window.removeEventListener("hashchange", handleChange);
  }, []);

  const navigate = (nextPath: string) => {
    if (currentPath() === nextPath) {
      setPath(nextPath);
      return;
    }
    window.location.hash = nextPath;
  };

  return [path, navigate];
}
