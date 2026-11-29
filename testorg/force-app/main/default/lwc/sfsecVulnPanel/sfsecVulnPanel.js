import { LightningElement } from 'lwc';

export default class SfsecVulnPanel extends LightningElement {
    renderUnsafe(value) {
        const node = this.template.querySelector('div');
        node.innerHTML = value;
    }
}
