import '@testing-library/jest-dom/vitest';
import { cleanup } from '@testing-library/react';
import { afterEach, vi } from 'vitest';

let mockViewportWidth = 1440;
let mockPrefersDark = false;

export function setMockViewportWidth(width: number): void {
  mockViewportWidth = width;
}

export function setMockPrefersDark(prefersDark: boolean): void {
  mockPrefersDark = prefersDark;
}

function createMemoryStorage(): Storage {
  const store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  };
}

const memoryStorage = createMemoryStorage();
Object.defineProperty(window, 'localStorage', {
  writable: true,
  configurable: true,
  value: memoryStorage,
});
Object.defineProperty(globalThis, 'localStorage', {
  writable: true,
  configurable: true,
  value: memoryStorage,
});

function evaluateMediaQuery(query: string): boolean {
  if (query.includes('prefers-color-scheme: dark')) {
    return mockPrefersDark;
  }

  const minMatch = query.match(/min-width:\s*([\d.]+)(px|em)/);
  const maxMatch = query.match(/max-width:\s*([\d.]+)(px|em)/);

  const toPx = (val: string, unit: string) =>
    unit === 'em' ? Number.parseFloat(val) * 16 : Number.parseFloat(val);

  let matches = true;
  if (minMatch && minMatch[1] && minMatch[2]) {
    matches = matches && mockViewportWidth >= toPx(minMatch[1], minMatch[2]);
  }
  if (maxMatch && maxMatch[1] && maxMatch[2]) {
    matches = matches && mockViewportWidth <= toPx(maxMatch[1], maxMatch[2]);
  }
  return matches;
}

Object.defineProperty(window, 'matchMedia', {
  writable: true,
  value: vi.fn().mockImplementation((query: string) => ({
    matches: evaluateMediaQuery(query),
    media: query,
    onchange: null,
    addListener: vi.fn(),
    removeListener: vi.fn(),
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    dispatchEvent: vi.fn(),
  })),
});

class ResizeObserverMock {
  observe = vi.fn();
  unobserve = vi.fn();
  disconnect = vi.fn();
}

Object.defineProperty(window, 'ResizeObserver', {
  writable: true,
  value: ResizeObserverMock,
});

Element.prototype.scrollIntoView = vi.fn();

afterEach(() => {
  cleanup();
  mockViewportWidth = 1440;
  mockPrefersDark = false;
  document.documentElement.removeAttribute('data-mantine-color-scheme');
  memoryStorage.clear();
});
