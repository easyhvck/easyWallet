use dioxus::prelude::*;
use wasm_bindgen::JsCast;

fn open_dialog_modal(dialog_id: &str) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(dialog_id))
    else {
        return;
    };
    if let Ok(dlg) = el.dyn_into::<web_sys::HtmlDialogElement>() {
        if !dlg.open() && dlg.show_modal().is_err() {
            dlg.set_open(true);
        }
    }
}

fn close_dialog_modal(dialog_id: &str) {
    if !cfg!(target_arch = "wasm32") {
        return;
    }
    let Some(el) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.get_element_by_id(dialog_id))
    else {
        return;
    };
    if let Ok(dlg) = el.dyn_into::<web_sys::HtmlDialogElement>() {
        dlg.set_return_value("");
        if dlg.open() {
            dlg.close();
        }
    }
}

#[component]
pub fn ModalDialog(
    id: String,
    labelled_by: String,
    on_close: EventHandler<()>,
    children: Element,
) -> Element {
    let id_mount = id.clone();
    let id_esc = id.clone();
    let id_backdrop = id.clone();

    rsx! {
        dialog {
            id: "{id}",
            class: "modal",
            aria_labelledby: "{labelled_by}",
            "closedby": "any",
            onmounted: move |_| {
                open_dialog_modal(&id_mount);
            },
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    e.prevent_default();
                    close_dialog_modal(&id_esc);
                    on_close.call(());
                }
            },
            onclick: move |_| {
                close_dialog_modal(&id_backdrop);
                on_close.call(());
            },
            div {
                class: "modal-body",
                onclick: move |e| e.stop_propagation(),
                {children}
            }
        }
    }
}
