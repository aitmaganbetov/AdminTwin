// Клиентская пагинация таблиц (Carbon pagination): размеры страницы и вырезка текущей страницы.

export const PAGE_SIZES = [25, 50, 100] as const;

export interface Page<T> {
  slice: T[];
  /** Номер страницы, зажатый в диапазон 1..pages (выдача могла сузиться после фильтрации или обновления). */
  page: number;
  pages: number;
  /** Номера первой и последней записи на странице (1-based), 0/0 для пустой выдачи. */
  from: number;
  to: number;
}

export function paginate<T>(items: readonly T[], page: number, size: number): Page<T> {
  const perPage = Math.max(1, Math.floor(size) || 1);
  const pages = Math.max(1, Math.ceil(items.length / perPage));
  const current = Math.min(Math.max(1, Math.floor(page) || 1), pages);
  const start = (current - 1) * perPage;
  const slice = items.slice(start, start + perPage);
  return {
    slice,
    page: current,
    pages,
    from: slice.length ? start + 1 : 0,
    to: start + slice.length,
  };
}
