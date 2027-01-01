// Both panels describe the applied snapshot. A newer editor draft has its own actions.
export const persistenceScript = String.raw`
  function draftScopeSummary(changes, site) {
    let outside = 0, broad = 0;
    for (const {selector} of changes) {
      if (!selector?.site) broad++;
      else if (site && (selector.site !== site.site || selector.vendor !== site.vendor)) outside++;
    }
    return {outside, broad};
  }
  function editorPrimaryAction(editing, retry, save) {
    if (editing) return {label:'Review changes…', action:'review'};
    if (retry) return {label:'Retry apply', action:'retryApply'};
    return save ? {label:'Save policy…', action:'saveApply'} : {label:'Save a copy…', action:'saveCopy'};
  }
  function policyStatus(value, editing = false) {
    const {file, unsaved, remembered, nextScan, message, retry} = value;
    const save = !!unsaved && !editing && !retry && value.canSave !== false;
    const remember = !!file && !unsaved && !editing && !remembered && !!value.canRemember;
    const summary = unsaved ? 'Applied to this review · Not saved'
      : file ? 'In use · ' + file : '';
    const detail = [
      message,
      unsaved && file && 'Source file · ' + file,
      file && !unsaved && (remembered ? 'Remembered for this selection' : !nextScan && 'This review only'),
      nextScan && (!remembered || unsaved) && (value.approvalNeeded ? 'Approval needed · ' : 'Next scan · ') + nextScan
    ].filter(Boolean).join(' · ');
    return {summary, detail, save, remember};
  }
`;
