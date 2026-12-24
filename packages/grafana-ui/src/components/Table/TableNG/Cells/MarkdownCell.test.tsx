import { render } from '@testing-library/react';

import { type Field, FieldType } from '@grafana/data';

import { MarkdownCell } from './MarkdownCell';

const makeField = (text: string): Field => ({
  name: 'notes',
  type: FieldType.string,
  values: [text],
  config: {},
  display: () => ({ text, numeric: 0 }),
});

describe('MarkdownCell', () => {
  it('renders markdown as HTML', () => {
    const { container } = render(<MarkdownCell field={makeField('**bold**')} rowIdx={0} />);
    expect(container.querySelector('.markdown-container strong')).toHaveTextContent('bold');
  });

  it('drops CSS url declarations from cell HTML', () => {
    const text = '<div style="color:red; background-image:url(/logout)">x</div>';
    const { container } = render(<MarkdownCell field={makeField(text)} rowIdx={0} />);
    expect(container.querySelector('.markdown-container')).toContainHTML('<div style="color:red;">x</div>');
    expect(container.querySelector('.markdown-container')?.innerHTML).not.toContain('/logout');
  });
});
