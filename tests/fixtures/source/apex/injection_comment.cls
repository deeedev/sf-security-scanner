public with sharing class InjectionComment {
    public static String load(String name) {
        // Database.query(name + 'x');
        String stored = 'Database.query(name + x) without sharing';
        return stored + name;
    }
}
