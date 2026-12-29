/*!
 * fflate is distributed under the MIT License.
 *
 * Copyright (c) 2026 Arjun Barrett
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
import { strToU8, zipSync } from 'fflate/browser';

const xmlDeclaration = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
const spreadsheetNs = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
const packageRelationships = 'http://schemas.openxmlformats.org/package/2006/relationships';
const officeRelationships = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
export class ExcelLimitError extends RangeError {}

const maxCellLength = 32_767;

const colours = {
  ink: '172D3B',
  navy: '102737',
  teal: '17665D',
  lightTeal: 'EAF5F1',
  stripe: 'F3F7F9',
  white: 'FFFFFF',
  muted: '445A68',
  orange: '7B3107',
  lightOrange: 'FFF1E4',
  input: 'EDF5FE',
  inputBorder: 'CEDFEC',
};

type Alignment = 'left' | 'center' | 'right';
type CellValue = string | number | undefined;

interface CellStyle {
  font: number;
  fill: number;
  alignment?: Alignment;
  border?: number;
  numFmt?: number;
}

const styles = {
  body: { font: 0, fill: 0 },
  stripe: { font: 0, fill: 4 },
  title: { font: 1, fill: 2 },
  subtitle: { font: 2, fill: 4 },
  navigation: { font: 3, fill: 3, alignment: 'center' },
  section: { font: 4, fill: 5 },
  header: { font: 5, fill: 3 },
  count: { font: 4, fill: 5, alignment: 'right' },
  edit: { font: 0, fill: 6, border: 1 },
  date: { font: 0, fill: 6, border: 1, numFmt: 164 },
  attention: { font: 6, fill: 7 },
  link: { font: 7, fill: 5 },
  rate: { font: 4, fill: 5, alignment: 'right', numFmt: 10 },
} satisfies Record<string, CellStyle>;

type Style = keyof typeof styles;
const styleNames = Object.keys(styles);
const styleXml = buildStyles();

export interface Cell {
  value?: CellValue;
  style?: Style;
  span?: number;
  destination?: { sheet: string; cell?: string };
}

export interface Row {
  cells: readonly (CellValue | Cell)[];
  style?: Style;
  height?: number;
  outline?: 'collapsed' | 'detail';
}

export interface Sheet {
  name: string;
  widths: readonly number[];
  rows: Iterable<Row>;
  freezeRows?: number;
  freezeColumns?: number;
  outlineAbove?: boolean;
  strictText?: boolean;
  filter?: { first: number; last: number };
  statusValidation?: { column: string; first: number; last: number };
  tabColor?: string;
}

function buildStyles(): string {
  const font = (color: string, size: number, extra = '') =>
    `<font>${extra}<sz val="${size}"/><color rgb="FF${color}"/><name val="Calibri"/><family val="2"/></font>`;
  const fonts = [
    font(colours.ink, 11),
    font(colours.white, 22, '<b/>'),
    font(colours.muted, 11),
    font(colours.white, 11, '<b/><u/>'),
    font(colours.teal, 11, '<b/>'),
    font(colours.white, 11, '<b/>'),
    font(colours.orange, 11, '<b/>'),
    font(colours.teal, 11, '<b/><u/>'),
  ];
  const fills = [colours.navy, colours.teal, colours.stripe, colours.lightTeal, colours.input, colours.lightOrange]
    .map((color) => `<fill><patternFill patternType="solid"><fgColor rgb="FF${color}"/><bgColor indexed="64"/></patternFill></fill>`);
  const formats = Object.values<CellStyle>(styles).map(({ font, fill, alignment = 'left', border = 0, numFmt = 0 }) =>
    `<xf numFmtId="${numFmt}" fontId="${font}" fillId="${fill}" borderId="${border}" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"${numFmt ? ' applyNumberFormat="1"' : ''}><alignment horizontal="${alignment}" vertical="center" wrapText="1"/></xf>`);
  return `${xmlDeclaration}<styleSheet xmlns="${spreadsheetNs}">`
    + '<numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy-mm-dd"/></numFmts>'
    + `<fonts count="${fonts.length}">${fonts.join('')}</fonts>`
    + `<fills count="${fills.length + 2}"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>${fills.join('')}</fills>`
    + '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
    + `<border><left/><right/><top/><bottom style="thin"><color rgb="FF${colours.inputBorder}"/></bottom><diagonal/></border></borders>`
    + '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    + `<cellXfs count="${formats.length}">${formats.join('')}</cellXfs>`
    + '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
}

function escapeXml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll('\r', '&#13;');
}

function cellText(value: string): string {
  const clipped = value.length > maxCellLength
    ? value.slice(0, maxCellLength - 1).replace(/[\uD800-\uDBFF]$/, '') + '…'
    : value;
  // XML 1.0 excludes some control characters and unmatched UTF-16 surrogates.
  // eslint-disable-next-line no-control-regex
  const clean = clipped.replace(/[^\u0009\u000A\u000D\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/gu, '\uFFFD');
  // SpreadsheetML interprets these sequences even inside text cells.
  return escapeXml(clean.replace(/_(?=x[\da-f]{4}_)/gi, '_x005F_'));
}

function columnName(column: number): string {
  let name = '';
  while (column > 0) {
    column--;
    name = String.fromCharCode(65 + column % 26) + name;
    column = Math.floor(column / 26);
  }
  return name;
}

function asCell(value: CellValue | Cell): Cell {
  return typeof value === 'object' ? value : { value };
}

function textHeight(value: string, width: number): number {
  const supportedWidth = Math.max(1, Math.floor(width * 0.88));
  const lines = value.slice(0, maxCellLength).split(/\r\n|\r|\n/);
  return lines.reduce((count, line) => count + Math.max(1, Math.ceil(line.length / supportedWidth)), 0) * 15 + 6;
}

function serializeSheet(sheet: Sheet): string {
  const rows: string[] = [];
  const merges: string[] = [];
  const links: string[] = [];
  const finalColumn = columnName(sheet.widths.length);

  for (const row of sheet.rows) {
    const rowNumber = rows.length + 1;
    let column = 0;
    let height = 22;
    const cells = row.cells.map((entry) => {
      const { value, span = 1, destination, style = row.style ?? 'body' } = asCell(entry);
      const address = columnName(column + 1) + rowNumber;
      if (span > 1) {
        merges.push(`<mergeCell ref="${address}:${columnName(column + span)}${rowNumber}"/>`);
      }
      if (destination) {
        const target = "'" + destination.sheet.replaceAll("'", "''") + "'!" + (destination.cell ?? 'A1');
        links.push(`<hyperlink ref="${address}" location="${escapeXml(target)}"/>`);
      }
      if (row.height === undefined && typeof value === 'string') {
        const width = sheet.widths.slice(column, column + span).reduce((total, item) => total + item, 0);
        height = Math.max(height, textHeight(value, width));
      }
      column += span;
      const attributes = `r="${address}" s="${styleNames.indexOf(style)}"`;
      if (typeof value === 'string') {
        if (sheet.strictText && value.length > maxCellLength) {
          throw new ExcelLimitError(`Cell ${address} in ${sheet.name} exceeds the Excel limit of 32,767 characters.`);
        }
        return `<c ${attributes} t="inlineStr"><is><t xml:space="preserve">${cellText(value)}</t></is></c>`;
      }
      if (typeof value === 'number' && Number.isFinite(value)) {
        return `<c ${attributes} t="n"><v>${value}</v></c>`;
      }
      return `<c ${attributes}/>`;
    });
    const outline = row.outline === 'detail' ? ' hidden="1" outlineLevel="1"'
      : row.outline === 'collapsed' ? ' collapsed="1"' : '';
    rows.push(`<row r="${rowNumber}" ht="${row.height ?? Math.min(height, 409)}" customHeight="1"${outline}>${cells.join('')}</row>`);
  }

  const columns = sheet.widths.map((width, index) =>
    `<col min="${index + 1}" max="${index + 1}" width="${width}" customWidth="1"/>`).join('');
  const topCell = `${columnName((sheet.freezeColumns ?? 0) + 1)}${(sheet.freezeRows ?? 0) + 1}`;
  const horizontalSplit = sheet.freezeColumns ? `xSplit="${sheet.freezeColumns}" ` : '';
  const activePane = sheet.freezeColumns ? 'bottomRight' : 'bottomLeft';
  const views = sheet.freezeRows
    ? `<pane ${horizontalSplit}ySplit="${sheet.freezeRows}" topLeftCell="${topCell}" activePane="${activePane}" state="frozen"/><selection pane="${activePane}" activeCell="${topCell}" sqref="${topCell}"/>`
    : '';
  const validation = sheet.statusValidation;
  const tabColor = sheet.tabColor ? `<tabColor rgb="FF${sheet.tabColor}"/>` : '';
  const outline = sheet.outlineAbove ? '<outlinePr summaryBelow="0" showOutlineSymbols="1"/>' : '';
  const rowOutlineLevel = sheet.outlineAbove ? ' outlineLevelRow="1"' : '';
  return `${xmlDeclaration}<worksheet xmlns="${spreadsheetNs}">`
    + (tabColor || outline ? `<sheetPr>${tabColor}${outline}</sheetPr>` : '')
    + `<dimension ref="A1:${finalColumn}${rows.length}"/>`
    + `<sheetViews><sheetView showGridLines="0" workbookViewId="0">${views}</sheetView></sheetViews>`
    + `<sheetFormatPr defaultRowHeight="22"${rowOutlineLevel}/><cols>${columns}</cols><sheetData>${rows.join('')}</sheetData>`
    + (sheet.filter ? `<autoFilter ref="A${sheet.filter.first}:${finalColumn}${sheet.filter.last}"/>` : '')
    + (merges.length ? `<mergeCells count="${merges.length}">${merges.join('')}</mergeCells>` : '')
    + (validation
      ? `<dataValidations count="1"><dataValidation type="list" allowBlank="1" showErrorMessage="1" errorTitle="Choose an action status" error="Select a status from the list." sqref="${validation.column}${validation.first}:${validation.column}${validation.last}"><formula1>"Open,In progress,Blocked,Verified"</formula1></dataValidation></dataValidations>`
      : '')
    + (links.length ? `<hyperlinks>${links.join('')}</hyperlinks>` : '')
    + '</worksheet>';
}

export function serializeWorkbook(sheets: readonly Sheet[]): Uint8Array {
  const files: Record<string, Uint8Array> = {};
  const parts = sheets.map((sheet, index) => {
    const id = index + 1;
    const path = `worksheets/sheet${id}.xml`;
    files[`xl/${path}`] = strToU8(serializeSheet(sheet));
    return { id, name: sheet.name, path };
  });
  const contentType = (part: string, mime: string) =>
    `<Override PartName="/xl/${part}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.${mime}+xml"/>`;
  files['[Content_Types].xml'] = strToU8(
    `${xmlDeclaration}<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`
    + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    + '<Default Extension="xml" ContentType="application/xml"/>'
    + contentType('workbook.xml', 'sheet.main')
    + contentType('styles.xml', 'styles')
    + parts.map(({ path }) => contentType(path, 'worksheet')).join('')
    + '</Types>',
  );
  const relationship = (id: number, type: string, target: string) =>
    `<Relationship Id="rId${id}" Type="${officeRelationships}/${type}" Target="${target}"/>`;
  files['_rels/.rels'] = strToU8(
    `${xmlDeclaration}<Relationships xmlns="${packageRelationships}">${relationship(1, 'officeDocument', 'xl/workbook.xml')}</Relationships>`,
  );
  files['xl/workbook.xml'] = strToU8(
    `${xmlDeclaration}<workbook xmlns="${spreadsheetNs}" xmlns:r="${officeRelationships}">`
    + '<bookViews><workbookView activeTab="0"/></bookViews><sheets>'
    + parts.map(({ id, name }) => `<sheet name="${escapeXml(name)}" sheetId="${id}" r:id="rId${id}"/>`).join('')
    + '</sheets></workbook>',
  );
  files['xl/_rels/workbook.xml.rels'] = strToU8(
    `${xmlDeclaration}<Relationships xmlns="${packageRelationships}">`
    + parts.map(({ id, path }) => relationship(id, 'worksheet', path)).join('')
    + relationship(parts.length + 1, 'styles', 'styles.xml')
    + '</Relationships>',
  );
  files['xl/styles.xml'] = strToU8(styleXml);
  return zipSync(files, { level: 3, mtime: new Date(2000, 0, 1) });
}
