// JS-Script (UM): pinentry.js @ 2026-12-07 17:26:31 +0000
const smartJ$UiPinEntry=new class{constructor(){"use strict";const u="smartJ$UiPinEntry";const o="r.20261207";const t=this;const d=console;const m=smartJ$Utils;const e=smartJ$Dom;const f=e.$;const g=false;const y=RegExp(/^[0-9]{1}$/);const s="\u2022";const h=`
	<style>
	div.pinentry-container {
		display: inline-block !important;
		text-align: center !important;
	}
	input.pinentry-input,
	input.pinentry-input[disabled] {
		font-size: 1rem !important;
		width: 24px !important;
		height: 24px !important;
		background: #FFFFFF;
		color: #444444;
		border: 1px solid #ECECEC !important;
		border-radius: 2px !important;
		margin: 0 !important;
		margin-right: 2px !important;
		padding: 0 !important;
		text-align: center !important;
	}
	input.pinentry-input {
		cursor: cell !important;
		pointer-events: none !important;
	}
	input.pinentry-input:focus {
		border-bottom: 1px solid #ED2558 !important;
		outline: none !important;
	}
	input.pinentry-input:nth-child(1),
	input.pinentry-input:last-child {
		cursor: text !important;
		pointer-events: all !important;
	}
	input.pinentry-input.dark,
	input.pinentry-input.dark[disabled] {
		background: #242424;
		color: #FFFFFF;
	}
	input.pinentry-input.xlsize,
	input.pinentry-input.xlsize[disabled] {
		font-size: 1.5rem !important;
		width: 48px !important;
		height: 48px !important;
	}
	</style>
	<div class="pinentry-container" data-version="[###VERSION|html###]">[###HTML-INPUTS###]</div>
	`;const n=(t,e)=>{const a="bindToDomElement";const p=m.updateObject({dark:false,xlsize:false,fields:6,placeholder:s,hideinput:true,delay:200,complete:t=>{}},e);if(typeof p.complete!=="function"){d.error(u,a,"Complete is Not a Function !");return}p.dark=!!p.dark;p.xlsize=!!p.xlsize;p.fields=m.format_number_int(p.fields,false);if(p.fields<4){p.fields=4}else if(p.fields>16){p.fields=16}p.placeholder=m.stringPureVal(p.placeholder,true);if(p.placeholder===""||p.placeholder.length!==1){p.placeholder=s}p.hideinput=!!p.hideinput;p.delay=m.format_number_int(p.delay,false);if(p.delay<50){p.delay=50}else if(p.delay>500){p.delay=500}t=m.create_htmid(m.stringPureVal(t,true));if(t===""){d.error(u,a,"Element ID is Empty or Invalid");return}if(f("#"+t).length<=0){d.error(u,a,"DOM Element Not Found:",t);return}let n="";for(let t=0;t<p.fields;t++){n+='<input id="pinentry-input-'+m.escape_html(t+1)+'" class="pinentry-input'+(p.dark?" dark":"")+(p.xlsize?" xlsize":"")+'" type="text" inputmode="numeric" maxlength="1" autocomplete="off" title="" data-field-num="'+m.escape_html(t+1)+'">'}const i=m.renderMarkersTpl(m.stringTrim(h),{VERSION:String(o),"HTML-INPUTS":String(n)});let c="";f("#"+t).off();const r=f("#"+t);r.empty().html(i);const l=r.find("input.pinentry-input");l.each((t,e)=>{const n=f(e);n.on("click",t=>{const e=f(t.currentTarget);e.val("");if(g){d.log(u,a,"DEBUG","Reset on Click")}});n.on("input",t=>{const e=f(t.currentTarget);const n=m.stringPureVal(e.val(),true);if(n===""||!y.test(n)){e.val("");if(g){d.log(u,a,"DEBUG","Input Value is Invalid:",n)}return}const i=m.stringPureVal(e.attr("data-field-num"),true);if(g){d.log(u,a,"DEBUG","Input on Field Num:",i)}const r=!!(i==="1");const l=!!(i===String(p.fields));if(!!r){c="";c+=String(n||"");if(g){d.log(u,a,"DEBUG","First Field, Reset PinCode")}}else if(!!l){c+=String(n||"");try{p.complete(c)}catch(t){d.error(u,a,"Complete FN Failed:",t)}c="";if(g){d.log(u,a,"DEBUG","Last Field, Call onComplete + Reset PinCode")}}else{c+=String(n||"")}if(!!p.hideinput){setTimeout(()=>{const t=m.stringPureVal(e.val(),true);if(t!==""){e.val(p.placeholder)}},p.delay)}const o=e.get(0).nextElementSibling||null;if(!!o){const s=f(o);if(s.length>0){s.focus();s.val("");return}}if(!!l){setTimeout(()=>{e.prop("disabled",true);setTimeout(()=>{e.prop("disabled",false)},p.delay)},p.delay);if(g){d.log(u,a,"DEBUG","Last Field, trigger Blur")}}else{d.warn(u,a,"DEBUG","Next Field not Found")}});n.on("keyup",t=>{const e=f(t.currentTarget);const n=m.stringPureVal(t.key,true).toLowerCase();if(n==="delete"){e.val("");const i=e.get(0).nextElementSibling||null;if(!!i){const r=f(i);if(r.length>0){r.focus()}}if(g){d.log(u,a,"DEBUG","KeyUp DELETE")}}else if(n==="backspace"){e.val("");const l=e.get(0).previousElementSibling||null;if(!!l){const o=f(l);if(o.length>0){o.focus()}}if(g){d.log(u,a,"DEBUG","KeyUp BACKSPACE")}}else{const l=e.get(0).previousElementSibling||null;if(!!l){const o=f(l);if(o.length>0){const s=m.stringPureVal(o.val(),true);if(s===""){e.val("")}}}if(g){d.log(u,a,"DEBUG","KeyUp:",n)}}})})};t.bindToDomElement=n;Object.seal(t);Object.freeze(t)}};window.smartJ$UiPinEntry=smartJ$UiPinEntry;
// #END
