'use strict';
// Extraction of marked blocks from the handlebars views, shared by the tools that read them.
//
// Deliberately NOT a regular expression over HTML (CodeQL js/bad-html-filtering, js/bad-tag-filter): a pattern like
// `<script[^>]*>...</script>` can be fooled by an attribute, a quote or a space in the end tag, and a block the pattern
// does not match is silently not checked. Instead every opening tag is located by position and the number of opening
// tags is compared with the number of extracted blocks. A mismatch is reported, so a hidden block is never invisible.

function openTagsOf(text, tagName) {
    const lower = String(text).toLowerCase();
    const needle = '<' + tagName.toLowerCase();
    const found = [];
    let at = 0;
    for (;;) {
        const i = lower.indexOf(needle, at);
        if (i < 0) { break; }
        const after = lower.charAt(i + needle.length);
        // `<div` must not match `<divider`, `<script` must not match `<scripts`
        if (after === '' || after === '>' || after === ' ' || after === '\t' || after === '\n' || after === '\r' || after === '/') {
            found.push(i);
        }
        at = i + needle.length;
    }
    return found;
}

// Returns { blocks, openers, complete } for every element of the given tag name. `blocks` holds the inner text of
// each element that is closed; `complete` is true when every opening tag produced a closed block.
function extractElements(text, tagName) {
    const lower = String(text).toLowerCase();
    const closer = '</' + tagName.toLowerCase();
    const opens = openTagsOf(text, tagName);
    const blocks = [];
    let complete = true;
    for (const start of opens) {
        const openEnd = lower.indexOf('>', start);
        const close = openEnd < 0 ? -1 : lower.indexOf(closer, openEnd);
        if (openEnd < 0 || close < 0) { complete = false; continue; }
        blocks.push(String(text).substring(openEnd + 1, close));
    }
    return { blocks: blocks, openers: opens.length, complete: complete && blocks.length === opens.length };
}

module.exports = { extractElements: extractElements, openTagsOf: openTagsOf, extractByClass: extractByClass };

// Elements of one tag whose class attribute holds one of the given class names. Every opening tag of that
// tag name is still counted, so a `<div>` the filter does not want is simply not in the result - and an
// opening tag that cannot be closed makes `complete` false.
function extractByClass(text, tagName, classNames) {
    const lower = String(text).toLowerCase();
    const opens = openTagsOf(text, tagName);
    const blocks = [];
    let complete = true;
    for (const start of opens) {
        const openEnd = lower.indexOf('>', start);
        if (openEnd < 0) { complete = false; continue; }
        const head = lower.substring(start, openEnd);
        const m = /class\s*=\s*["']([^"']*)["']/.exec(head);
        const classes = m ? m[1].split(/\s+/) : [];
        if (!classNames.some(function (c) { return classes.indexOf(c) >= 0; })) { continue; }
        const close = lower.indexOf('</' + tagName.toLowerCase(), openEnd);
        if (close < 0) { complete = false; continue; }
        blocks.push(String(text).substring(openEnd + 1, close));
    }
    return { blocks: blocks, complete: complete };
}

