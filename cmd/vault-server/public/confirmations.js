window.vaultConfirm = async function(message, options = {}) {
  const openDialogs = document.querySelectorAll('dialog[open]');
  const target = options.target || openDialogs[openDialogs.length - 1] || 'body';
  const result = await window.Swal.fire({
    target,
    title: options.title || 'Confirm action',
    text: message,
    icon: options.icon || 'warning',
    showCancelButton: true,
    confirmButtonText: options.confirmButtonText || 'Confirm',
    cancelButtonText: options.cancelButtonText || 'Cancel',
    reverseButtons: true,
    focusCancel: true,
    allowOutsideClick: false,
    buttonsStyling: false,
    customClass: {
      confirmButton: 'button danger',
      cancelButton: 'button button-outline'
    }
  });
  return result.isConfirmed;
};
