import { LightningElement } from 'lwc';

export default class Vulnerable extends LightningElement {
    renderUnsafe(value) {
        this.template.querySelector('div').innerHTML = value;
        document.write(value);
        eval(value);
        const built = new Function(value);
        return built;
    }
}
