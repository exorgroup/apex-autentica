<?php

/**
 * Copyright EXOR Group ltd 2025
 * Version 1.0.0.0
 * APEX Laravel Autentica Authentication System
 * Description: Permission system configuration file. Defines permission types, caching strategies,
 *              and default permission settings for the authorization system.
 * URL: exorgroup/apex-autentica/config/permissions.php
 */

return [
    /*
    |--------------------------------------------------------------------------
    | Permission Types
    |--------------------------------------------------------------------------
    |
    | Define the available permission types in the system.
    |
    */

    'types' => [
        'create' => 'can_create',
        'read' => 'can_read',
        'update' => 'can_update',
        'delete' => 'can_delete',
        'print' => 'can_print',
        'history' => 'can_history',
    ],

    /*
    |--------------------------------------------------------------------------
    | Resource Types
    |--------------------------------------------------------------------------
    |
    | Define the types of resources that can have permissions.
    |
    */

    'resource_types' => [
        'model',
        'function',
        'module',
    ],

    /*
    |--------------------------------------------------------------------------
    | Permission Caching
    |--------------------------------------------------------------------------
    |
    | Configure permission caching settings.
    |
    */

    'cache' => [
        'enabled' => env('PERMISSIONS_CACHE_ENABLED', true),
        'ttl' => env('PERMISSIONS_CACHE_TTL', 3600), // seconds
        'prefix' => 'autentica_permissions',
        'tag' => 'autentica_permissions',
    ],

    /*
    |--------------------------------------------------------------------------
    | Default Permissions
    |--------------------------------------------------------------------------
    |
    | Define default permissions for new users/groups.
    |
    */

    'defaults' => [
        'user' => [
            // Resource identifier => permissions array
        ],
        'group' => [
            // Resource identifier => permissions array
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Permission Inheritance
    |--------------------------------------------------------------------------
    |
    | Configure how permissions are inherited.
    |
    */

    'inheritance' => [
        'user_overrides_group' => true,
        'most_permissive_wins' => true,
    ],

    /*
    |--------------------------------------------------------------------------
    | Custom Permissions
    |--------------------------------------------------------------------------
    |
    | Configure custom permission handling.
    |
    */

    'custom' => [
        'separator' => ',',
        'max_length' => 255,

        /*
         * The custom actions each resource offers, as resource identifier => [action => label]:
         * what a permissions screen lists beside the six standard ones. A package that defines
         * resources contributes its own entries (per key, the host winning). A custom action
         * not listed here can still be granted in code; it just has no checkbox.
         *
         *     'actions' => ['tenants' => ['suspend' => 'Suspend', 'impersonate' => 'Sign in as']],
         */
        'actions' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Protected groups
    |--------------------------------------------------------------------------
    |
    | Groups that may not be renamed, deleted, or have their permission matrix
    | rewritten, and whose last member may not be removed.
    |
    | A host matches its administrator group BY NAME, so renaming it turns every
    | administrator check in that application false — including the one guarding
    | the screen that renamed it. Configuration rather than a constant, because
    | the name belongs to the host: not every installation calls it the same thing.
    |
    | Enforced by Apex\Autentica\Core\Services\GroupAdministration. P/004.
    |
    */

    'protected_groups' => ['Administrators'],

];
